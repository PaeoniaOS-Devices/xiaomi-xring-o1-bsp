/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * MOD05 C-P0-1 Regression & Adversarial Unit Test Suite:
 *   1. Dual-stage isolated ISP worker watchdog:
 *      - Real 11.5s preflight PASS + 5.0s main_init (total ~16.5s > old 12.5s bug)
 *        succeeds in generation=1 without premature SIGKILL.
 *      - Short-budget dual-stage check (preflight + main_init both succeed).
 *   2. Real preflight hang:
 *      - Internal preflight child timeout promptly degrades with 0 zombies/orphans.
 *      - Silent worker hang in preflight killed at stage_budget (~probe+2000ms),
 *        not stalling until total_budget (~2*probe+4000ms), 0 zombies.
 *   3. Real main_init hang after preflight PASS:
 *      - Stage timer resets on EVT_STAGE(preflight_pass), then parent watchdog
 *        kills & reaps hung worker at main_init stage_budget, 0 zombies, updates
 *        cam.host.status and cam_host_summary.txt.
 *   4. Exhausting all 8 initial degraded retries no longer locks DEGRADED_SW forever:
 *      - Zero background retry storm after 8 retries.
 *      - Zero retry storm during cooldown on repeated Acquire/Enum calls.
 *      - After cooldown expires, client Acquire heals back to OS4_HW(1) and delivers
 *        live non-black frame.
 *      - EnumCameras also triggers cooldown-gated on-demand reprobe without resetting
 *        degraded_retries when the reprobe still fails.
 *   5. sensor.v1 socket readiness edge (absent -> S_ISSOCK) triggers self-heal back
 *      to OS4_HW(1) with cooldown storm protection (no client requests needed).
 *   6. Multi-threaded concurrency under TSan (8 threads x 60 rounds + concurrent
 *      SOCK_SEQPACKET clients): zero data races, zero deadlocks.
 *   7. Atomic 0644 summary writer security & hygiene:
 *      - Enforces 0644 under umask(0077), zero leftover .tmp files.
 *      - Rejects symlink dst (ELOOP), FIFO dst (EINVAL, non-blocking), dir dst,
 *        symlink parent (incl. double-slash bypass), relative & dot/dotdot paths.
 *   8. Process-wide fd_delta == 0 across entire test run.
 * ============================================================================ */

#include "cam_client_session.h"
#include "cam_server_core.h"

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <string>
#include <vector>

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

namespace {

uint64_t now_mono_ms()
{
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
           static_cast<uint64_t>(ts.tv_nsec) / 1000000ULL;
}

int count_open_fds()
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) {
        return -1;
    }
    int dfd = dirfd(d);
    int cnt = 0;
    struct dirent *ent = nullptr;
    while ((ent = readdir(d)) != nullptr) {
        if (ent->d_name[0] < '0' || ent->d_name[0] > '9') {
            continue;
        }
        int fd = atoi(ent->d_name);
        if (fd == dfd) {
            continue;
        }
        ++cnt;
    }
    closedir(d);
    return cnt;
}

int create_memfd_sized(const char *name, size_t bytes)
{
    int fd = static_cast<int>(syscall(SYS_memfd_create, name, MFD_CLOEXEC));
    assert(fd >= 0);
    assert(ftruncate(fd, static_cast<off_t>(bytes)) == 0);
    return fd;
}

std::string read_text_file(const std::string &path)
{
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        return "";
    }
    std::string out;
    char buf[512];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n > 0) {
            out.append(buf, static_cast<size_t>(n));
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            break;
        }
    }
    close(fd);
    return out;
}

void write_empty_file(const std::string &path)
{
    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    assert(fd >= 0);
    close(fd);
}

void clear_mock_env()
{
    unsetenv("DIJUN_MOCK_RCAM_MODE");
    unsetenv("DIJUN_MOCK_PROVIDER_BLOCK_MS");
    unsetenv("DIJUN_MOCK_PREFLIGHT_BLOCK_MS");
    unsetenv("DIJUN_MOCK_MAIN_INIT_BLOCK_MS");
    unsetenv("DIJUN_MOCK_CALL_SEQ_FILE");
    unsetenv("DIJUN_MOCK_FAIL_UNTIL_CALL");
    unsetenv("DIJUN_MOCK_FAIL_WHILE_FILE_EXISTS");
    unsetenv("DIJUN_MOCK_ABORT_WHILE_FILE_EXISTS");
    unsetenv("DIJUN_CAM_REPROBE_COOLDOWN_MS");
    unsetenv("DIJUN_SENSOR_SOCKET_PATH");
    unsetenv("DIJUN_CAM_HOST_SUMMARY_PATH");
    unsetenv("DIJUN_CAM_HOST_STATUS_FILE");
    unsetenv("DIJUN_TEST_SILENT_HANG_WORKER");
}

struct ServerThreadCtx {
    DijunCamServerCore *core;
    const char *sock_path;
    volatile sig_atomic_t *stop_flag;
};

void *run_server_thread(void *arg)
{
    auto *ctx = static_cast<ServerThreadCtx *>(arg);
    (void)ctx->core->RunLoop(ctx->sock_path, true, ctx->stop_flag);
    return nullptr;
}

void wait_socket_ready(const std::string &sock_path, uint64_t timeout_ms)
{
    const uint64_t t0 = now_mono_ms();
    while (now_mono_ms() - t0 < timeout_ms) {
        struct stat st{};
        if (lstat(sock_path.c_str(), &st) == 0 && S_ISSOCK(st.st_mode)) {
            return;
        }
        usleep(5000);
    }
    fprintf(stderr, "[FAIL] socket did not appear: %s\n", sock_path.c_str());
    assert(false);
}

bool wait_pid_gone(pid_t pid, uint64_t timeout_ms)
{
    if (pid <= 0) {
        return true;
    }
    const uint64_t t0 = now_mono_ms();
    while (now_mono_ms() - t0 < timeout_ms) {
        if (kill(pid, 0) != 0 && errno == ESRCH) {
            return true;
        }
        /* Check if zombie still lingering */
        char stat_p[64];
        snprintf(stat_p, sizeof(stat_p), "/proc/%d/stat", static_cast<int>(pid));
        std::string st = read_text_file(stat_p);
        if (st.empty()) {
            return true;
        }
        usleep(10000);
    }
    return false;
}

int bind_dummy_unix_socket(const std::string &path)
{
    (void)unlink(path.c_str());
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    assert(fd >= 0);
    struct sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    assert(path.size() < sizeof(addr.sun_path));
    memcpy(addr.sun_path, path.c_str(), path.size() + 1u);
    assert(bind(fd, reinterpret_cast<const struct sockaddr *>(&addr), sizeof(addr)) == 0);
    assert(listen(fd, 2) == 0);
    return fd;
}

void test_budget_math_invariants()
{
    assert(DijunCamServerCore::CalcStageWatchdogBudgetMs(12000ULL) == 14000ULL);
    assert(DijunCamServerCore::CalcTotalWatchdogBudgetMs(12000ULL, false) == 28000ULL);
    assert(DijunCamServerCore::CalcTotalWatchdogBudgetMs(12000ULL, false) >= 2ULL * 12000ULL + 4000ULL);
    assert(DijunCamServerCore::CalcTotalWatchdogBudgetMs(12000ULL, true) == 14000ULL);
    assert(DijunCamServerCore::CalcStageWatchdogBudgetMs(200ULL) == 2200ULL);
    assert(DijunCamServerCore::CalcTotalWatchdogBudgetMs(200ULL, false) == 4400ULL);
    /* Saturating arithmetic invariants (no uint64_t wrap-around on extreme inputs) */
    assert(DijunCamServerCore::CalcStageWatchdogBudgetMs(UINT64_MAX) == UINT64_MAX);
    assert(DijunCamServerCore::CalcStageWatchdogBudgetMs(UINT64_MAX - 10ULL) == UINT64_MAX);
    assert(DijunCamServerCore::CalcTotalWatchdogBudgetMs(UINT64_MAX, false) == UINT64_MAX);
    assert(DijunCamServerCore::CalcTotalWatchdogBudgetMs((1ULL << 63), false) == UINT64_MAX);
    assert(DijunCamServerCore::CalcTotalWatchdogBudgetMs(UINT64_MAX, true) == UINT64_MAX);
    printf("[CAM-WD-0] PASS: dual-stage budget invariants (12s -> stage=14s, total=28s, saturating)\n");
}

/* Case 1: Real 11.5s preflight PASS + 5.0s main_init (total ~16.5s > old 12.5s hard kill) */
void test_case1_real_11500ms_preflight_plus_5000ms_main_init(
    const std::string &mock_so, const std::string &work_dir)
{
    clear_mock_env();
    const std::string sock = work_dir + "/c1_16s.sock";
    const std::string cap = work_dir + "/c1_caps";
    const std::string seq = work_dir + "/c1_seq.txt";
    const std::string summary = work_dir + "/c1_summary.txt";
    const std::string hstatus = work_dir + "/c1_host.status";
    mkdir(cap.c_str(), 0755);
    (void)unlink(seq.c_str());
    (void)unlink(summary.c_str());
    (void)unlink(hstatus.c_str());

    setenv("DIJUN_MOCK_CALL_SEQ_FILE", seq.c_str(), 1);
    setenv("DIJUN_MOCK_PREFLIGHT_BLOCK_MS", "11500", 1);
    setenv("DIJUN_MOCK_MAIN_INIT_BLOCK_MS", "5000", 1);
    setenv("DIJUN_CAM_HOST_SUMMARY_PATH", summary.c_str(), 1);
    setenv("DIJUN_CAM_HOST_STATUS_FILE", hstatus.c_str(), 1);

    DijunCamServerCore srv;
    struct dijun_os4_probe_cfg cfg{};
    cfg.provider_so_path = mock_so.c_str();
    cfg.enable_hw_probe = 1u;
    cfg.require_xrisp_dev = 0u;
    cfg.skip_fork_preflight = 0u;
    cfg.preflight_timeout_ms = 12000u; /* exact production default */
    srv.InitIsolatedWorker(&cfg, cap.c_str(), "/proc/self/exe");

    volatile sig_atomic_t stop = 0;
    ServerThreadCtx sctx{&srv, sock.c_str(), &stop};
    pthread_t tid = 0;
    const uint64_t t0 = now_mono_ms();
    assert(pthread_create(&tid, nullptr, run_server_thread, &sctx) == 0);
    wait_socket_ready(sock, 3000ULL);

    bool saw_preflight_pass_in_main_phase = false;
    bool became_ready = false;
    DijunCamServerCore::WorkerWatchdogDiag diag{};
    while (now_mono_ms() - t0 < 25000ULL) {
        srv.GetWorkerWatchdogDiag(&diag);
        if (diag.worker_state == 1 && diag.init_phase == 2u &&
            strcmp(diag.preflight_status, "pass") == 0) {
            saw_preflight_pass_in_main_phase = true;
        }
        if (diag.worker_state == 2 && diag.backend == DIJUN_CAM_BACKEND_OS4_HW) {
            became_ready = true;
            break;
        }
        assert(diag.worker_state != 3); /* MUST NOT prematurely drop into DEGRADED_SW at 12.5s! */
        usleep(50000);
    }
    const uint64_t wall_ms = now_mono_ms() - t0;
    assert(saw_preflight_pass_in_main_phase);
    assert(became_ready);
    assert(wall_ms >= 16000ULL);
    assert(diag.generation == 1u);
    assert(diag.degraded_retries == 0u);
    assert(strcmp(diag.preflight_status, "pass") == 0);
    assert(diag.preflight_elapsed_ms >= 11000ULL);
    assert(diag.main_init_elapsed_ms >= 4500ULL);
    assert(diag.total_init_elapsed_ms >= 16000ULL);
    assert(diag.stage_budget_ms == 14000ULL);
    assert(diag.total_budget_ms == 28000ULL);

    struct stat sst{};
    assert(lstat(summary.c_str(), &sst) == 0);
    assert(S_ISREG(sst.st_mode));
    assert((sst.st_mode & 0777) == 0644);
    std::string stxt = read_text_file(summary);
    assert(stxt.find("backend=OS4_HW(1)\n") != std::string::npos);
    assert(stxt.find("preflight_status=pass\n") != std::string::npos);
    assert(stxt.find("stage_budget_ms=14000\n") != std::string::npos);
    assert(stxt.find("total_budget_ms=28000\n") != std::string::npos);

    __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
    pthread_join(tid, nullptr);
    (void)unlink(seq.c_str());
    (void)unlink(summary.c_str());
    (void)unlink(hstatus.c_str());
    (void)unlink((sock + ".lock").c_str());
    clear_mock_env();

    printf("[CAM-WD-1] PASS: 11.5s preflight PASS + 5.0s main_init succeeded in gen=1 (pf=%llums main=%llums total=%llums wall=%llums)\n",
           static_cast<unsigned long long>(diag.preflight_elapsed_ms),
           static_cast<unsigned long long>(diag.main_init_elapsed_ms),
           static_cast<unsigned long long>(diag.total_init_elapsed_ms),
           static_cast<unsigned long long>(wall_ms));
}

/* Case 2a & 2b: Real preflight hang (child timeout + silent worker hang) reaped cleanly */
void test_case2_preflight_hang_timeout_and_reap(
    const std::string &mock_so, const std::string &work_dir)
{
    /* 2a: provider blocks 15s inside preflight_child, probe_timeout_ms=200 */
    clear_mock_env();
    const std::string sock_a = work_dir + "/c2a.sock";
    const std::string cap_a = work_dir + "/c2a_caps";
    const std::string seq_a = work_dir + "/c2a_seq.txt";
    const std::string sum_a = work_dir + "/c2a_sum.txt";
    const std::string hst_a = work_dir + "/c2a_hst.status";
    mkdir(cap_a.c_str(), 0755);

    setenv("DIJUN_MOCK_CALL_SEQ_FILE", seq_a.c_str(), 1);
    setenv("DIJUN_MOCK_PREFLIGHT_BLOCK_MS", "15000", 1);
    setenv("DIJUN_MOCK_MAIN_INIT_BLOCK_MS", "0", 1);
    setenv("DIJUN_CAM_HOST_SUMMARY_PATH", sum_a.c_str(), 1);
    setenv("DIJUN_CAM_HOST_STATUS_FILE", hst_a.c_str(), 1);

    {
        DijunCamServerCore srv;
        struct dijun_os4_probe_cfg cfg{};
        cfg.provider_so_path = mock_so.c_str();
        cfg.enable_hw_probe = 1u;
        cfg.require_xrisp_dev = 0u;
        cfg.skip_fork_preflight = 0u;
        cfg.preflight_timeout_ms = 200u;
        srv.InitIsolatedWorker(&cfg, cap_a.c_str(), "/proc/self/exe");

        volatile sig_atomic_t stop = 0;
        ServerThreadCtx sctx{&srv, sock_a.c_str(), &stop};
        pthread_t tid = 0;
        const uint64_t t0 = now_mono_ms();
        assert(pthread_create(&tid, nullptr, run_server_thread, &sctx) == 0);
        wait_socket_ready(sock_a, 3000ULL);

        pid_t first_pid = 0;
        DijunCamServerCore::WorkerWatchdogDiag diag{};
        bool hit_degraded = false;
        while (now_mono_ms() - t0 < 2500ULL) {
            srv.GetWorkerWatchdogDiag(&diag);
            if (first_pid == 0 && diag.worker_pid > 0) {
                first_pid = static_cast<pid_t>(diag.worker_pid);
            }
            if (diag.generation == 1u && diag.worker_state == 3) {
                hit_degraded = true;
                break;
            }
            usleep(10000);
        }
        const uint64_t dt = now_mono_ms() - t0;
        assert(hit_degraded);
        assert(dt < 2000ULL);
        assert(diag.worker_pid == 0);
        assert(strcmp(diag.preflight_status, "timeout") == 0);
        assert(strcmp(diag.reason, "hal_probe_timeout_fallback") == 0);
        assert(wait_pid_gone(first_pid, 1000ULL));

        __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
        pthread_join(tid, nullptr);
    }
    (void)unlink(seq_a.c_str());
    (void)unlink(sum_a.c_str());
    (void)unlink(hst_a.c_str());
    (void)unlink((sock_a + ".lock").c_str());

    /* 2b: Worker itself silently hangs in preflight without sending any IPC ->
     * parent watchdog kills at stage_budget (~probe_timeout_ms + 2000ms), before total_budget (~4400ms). */
    clear_mock_env();
    const std::string sock_b = work_dir + "/c2b.sock";
    const std::string cap_b = work_dir + "/c2b_caps";
    const std::string sum_b = work_dir + "/c2b_sum.txt";
    const std::string hst_b = work_dir + "/c2b_hst.status";
    mkdir(cap_b.c_str(), 0755);
    setenv("DIJUN_TEST_SILENT_HANG_WORKER", "1", 1);
    setenv("DIJUN_CAM_HOST_SUMMARY_PATH", sum_b.c_str(), 1);
    setenv("DIJUN_CAM_HOST_STATUS_FILE", hst_b.c_str(), 1);

    {
        DijunCamServerCore srv;
        struct dijun_os4_probe_cfg cfg{};
        cfg.provider_so_path = mock_so.c_str();
        cfg.enable_hw_probe = 1u;
        cfg.require_xrisp_dev = 0u;
        cfg.skip_fork_preflight = 0u;
        cfg.preflight_timeout_ms = 200u; /* stage=2200ms, total=4400ms */
        srv.InitIsolatedWorker(&cfg, cap_b.c_str(), "/proc/self/exe");

        volatile sig_atomic_t stop = 0;
        ServerThreadCtx sctx{&srv, sock_b.c_str(), &stop};
        pthread_t tid = 0;
        const uint64_t t0 = now_mono_ms();
        assert(pthread_create(&tid, nullptr, run_server_thread, &sctx) == 0);
        wait_socket_ready(sock_b, 3000ULL);

        pid_t hung_pid = 0;
        DijunCamServerCore::WorkerWatchdogDiag diag{};
        bool killed = false;
        while (now_mono_ms() - t0 < 4000ULL) {
            srv.GetWorkerWatchdogDiag(&diag);
            if (hung_pid == 0 && diag.worker_pid > 0) {
                hung_pid = static_cast<pid_t>(diag.worker_pid);
            }
            if (diag.generation == 1u && diag.worker_state == 3) {
                killed = true;
                break;
            }
            usleep(15000);
        }
        const uint64_t dt = now_mono_ms() - t0;
        assert(killed);
        assert(dt >= 2100ULL && dt < 3600ULL); /* Killed at stage_budget, NOT total_budget (4400ms) */
        assert(diag.worker_pid == 0);
        assert(strcmp(diag.preflight_status, "timeout") == 0);
        assert(strcmp(diag.last_fail_reason, "preflight_stage_timeout") == 0);
        assert(wait_pid_gone(hung_pid, 1000ULL));

        std::string htxt = read_text_file(hst_b);
        assert(htxt.find("backend=DEGRADED_SW(0) reason=hal_probe_timeout_fallback") != std::string::npos);

        __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
        pthread_join(tid, nullptr);
    }
    (void)unlink(sum_b.c_str());
    (void)unlink(hst_b.c_str());
    (void)unlink((sock_b + ".lock").c_str());
    clear_mock_env();

    printf("[CAM-WD-2] PASS: preflight hang (child timeout + silent worker hang) killed & reaped with 0 zombies\n");
}

/* Case 3: preflight PASS, then main_init hangs -> killed at main_init stage_budget, 0 zombies */
void test_case3_main_init_hang_timeout_and_reap(
    const std::string &mock_so, const std::string &work_dir)
{
    clear_mock_env();
    const std::string sock = work_dir + "/c3.sock";
    const std::string cap = work_dir + "/c3_caps";
    const std::string seq = work_dir + "/c3_seq.txt";
    const std::string sum = work_dir + "/c3_sum.txt";
    const std::string hst = work_dir + "/c3_hst.status";
    mkdir(cap.c_str(), 0755);

    setenv("DIJUN_MOCK_CALL_SEQ_FILE", seq.c_str(), 1);
    setenv("DIJUN_MOCK_PREFLIGHT_BLOCK_MS", "60", 1);
    setenv("DIJUN_MOCK_MAIN_INIT_BLOCK_MS", "15000", 1);
    setenv("DIJUN_CAM_HOST_SUMMARY_PATH", sum.c_str(), 1);
    setenv("DIJUN_CAM_HOST_STATUS_FILE", hst.c_str(), 1);

    DijunCamServerCore srv;
    struct dijun_os4_probe_cfg cfg{};
    cfg.provider_so_path = mock_so.c_str();
    cfg.enable_hw_probe = 1u;
    cfg.require_xrisp_dev = 0u;
    cfg.skip_fork_preflight = 0u;
    cfg.preflight_timeout_ms = 200u; /* stage=2200ms */
    srv.InitIsolatedWorker(&cfg, cap.c_str(), "/proc/self/exe");

    volatile sig_atomic_t stop = 0;
    ServerThreadCtx sctx{&srv, sock.c_str(), &stop};
    pthread_t tid = 0;
    const uint64_t t0 = now_mono_ms();
    assert(pthread_create(&tid, nullptr, run_server_thread, &sctx) == 0);
    wait_socket_ready(sock, 3000ULL);

    pid_t hung_pid = 0;
    bool saw_pf_pass = false;
    bool killed = false;
    DijunCamServerCore::WorkerWatchdogDiag diag{};
    while (now_mono_ms() - t0 < 4200ULL) {
        srv.GetWorkerWatchdogDiag(&diag);
        if (hung_pid == 0 && diag.worker_pid > 0) {
            hung_pid = static_cast<pid_t>(diag.worker_pid);
        }
        if (diag.generation == 1u && strcmp(diag.preflight_status, "pass") == 0) {
            saw_pf_pass = true;
        }
        if (diag.generation == 1u && diag.worker_state == 3) {
            killed = true;
            break;
        }
        usleep(15000);
    }
    const uint64_t dt = now_mono_ms() - t0;
    assert(saw_pf_pass);
    assert(killed);
    assert(dt >= 2150ULL && dt < 3900ULL);
    assert(diag.worker_pid == 0);
    assert(strcmp(diag.preflight_status, "pass") == 0);
    assert(strcmp(diag.reason, "hal_probe_timeout_fallback") == 0);
    assert(strcmp(diag.last_fail_reason, "main_init_stage_timeout") == 0);
    assert(wait_pid_gone(hung_pid, 1000ULL));

    std::string stxt = read_text_file(sum);
    assert(stxt.find("preflight_status=pass\n") != std::string::npos);
    assert(stxt.find("last_fail_reason=main_init_stage_timeout\n") != std::string::npos);
    std::string htxt = read_text_file(hst);
    assert(htxt.find("backend=DEGRADED_SW(0) reason=hal_probe_timeout_fallback") != std::string::npos);

    __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
    pthread_join(tid, nullptr);
    (void)unlink(seq.c_str());
    (void)unlink(sum.c_str());
    (void)unlink(hst.c_str());
    (void)unlink((sock + ".lock").c_str());
    clear_mock_env();

    printf("[CAM-WD-3] PASS: main_init hang after preflight PASS killed at %llums & reaped (0 zombies)\n",
           static_cast<unsigned long long>(dt));
}

/* Case 4: Exhaust 8 retries -> no storm in cooldown -> Acquire & Enum on-demand self-heal to OS4_HW(1) */
void test_case4_exhaust_8_retries_cooldown_and_ondemand_heal(
    const std::string &mock_so, const std::string &work_dir)
{
    clear_mock_env();
    const std::string sock = work_dir + "/c4.sock";
    const std::string cap = work_dir + "/c4_caps";
    const std::string fail_flag = work_dir + "/c4_fail.flag";
    const std::string sum = work_dir + "/c4_sum.txt";
    mkdir(cap.c_str(), 0755);
    write_empty_file(fail_flag);

    setenv("DIJUN_MOCK_FAIL_WHILE_FILE_EXISTS", fail_flag.c_str(), 1);
    setenv("DIJUN_CAM_REPROBE_COOLDOWN_MS", "500", 1);
    setenv("DIJUN_CAM_HOST_SUMMARY_PATH", sum.c_str(), 1);

    DijunCamServerCore srv;
    struct dijun_os4_probe_cfg cfg{};
    cfg.provider_so_path = mock_so.c_str();
    cfg.enable_hw_probe = 1u;
    cfg.require_xrisp_dev = 0u;
    cfg.skip_fork_preflight = 1u; /* fast null_provider failure to exercise all 8 real backoffs */
    srv.InitIsolatedWorker(&cfg, cap.c_str(), "/proc/self/exe");

    volatile sig_atomic_t stop = 0;
    ServerThreadCtx sctx{&srv, sock.c_str(), &stop};
    pthread_t tid = 0;
    const uint64_t t0 = now_mono_ms();
    assert(pthread_create(&tid, nullptr, run_server_thread, &sctx) == 0);
    wait_socket_ready(sock, 3000ULL);

    /* Wait for initial spawn (gen=1) + all 8 exponential backoff retries (gen=9, ~15.8s total) */
    DijunCamServerCore::WorkerWatchdogDiag diag{};
    while (now_mono_ms() - t0 < 25000ULL) {
        srv.GetWorkerWatchdogDiag(&diag);
        if (diag.degraded_retries == 8u && diag.worker_state == 3 && diag.worker_pid == 0) {
            break;
        }
        usleep(30000);
    }
    assert(diag.degraded_retries == 8u);
    assert(diag.generation == 9u);
    assert(diag.worker_state == 3);
    assert(diag.ondemand_reprobes == 0u);

    /* Connect client and immediately hammer EnumCameras + Acquire during 500ms cooldown -> ZERO storm */
    DijunCamClientSession cli;
    assert(cli.Connect(sock.c_str()) == 0);
    for (int i = 0; i < 5; ++i) {
        struct dijun_cam_enum_resp eresp{};
        assert(cli.EnumCameras(&eresp) == 0);
        assert(eresp.hal_backend == DIJUN_CAM_BACKEND_DEGRADED_SW);
        struct dijun_cam_acquire_resp aresp{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp) == 0);
        assert(aresp.reserved == DIJUN_CAM_BACKEND_DEGRADED_SW);
        assert(cli.ReleaseSession() == 0);
        usleep(20000);
    }
    srv.GetWorkerWatchdogDiag(&diag);
    assert(diag.generation == 9u);
    assert(diag.ondemand_reprobes == 0u);

    /* Wait past 500ms cooldown with NO client requests -> periodic tick MUST NOT auto-storm */
    usleep(600000);
    srv.GetWorkerWatchdogDiag(&diag);
    assert(diag.generation == 9u);
    assert(diag.ondemand_reprobes == 0u);

    /* Trigger EnumCameras while fail_flag STILL exists -> 1 on-demand probe fails, retries stays 8 (no 8x storm) */
    {
        struct dijun_cam_enum_resp eresp{};
        assert(cli.EnumCameras(&eresp) == 0);
    }
    const uint64_t tf0 = now_mono_ms();
    while (now_mono_ms() - tf0 < 2000ULL) {
        srv.GetWorkerWatchdogDiag(&diag);
        if (diag.generation == 10u && diag.worker_state == 3 && diag.worker_pid == 0) {
            break;
        }
        usleep(15000);
    }
    assert(diag.generation == 10u);
    assert(diag.ondemand_reprobes == 1u);
    assert(diag.degraded_retries == 8u); /* MUST stay 8 so no second 8-shot burst triggers */
    assert(strcmp(diag.last_trigger, "client_enum") == 0);

    /* Remove fail_flag right after gen=10 failed; during cooldown Acquire MUST be throttled */
    assert(unlink(fail_flag.c_str()) == 0);
    {
        struct dijun_cam_acquire_resp aresp{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp) == 0);
        assert(aresp.reserved == DIJUN_CAM_BACKEND_DEGRADED_SW);
        assert(cli.ReleaseSession() == 0);
    }
    srv.GetWorkerWatchdogDiag(&diag);
    assert(diag.generation == 10u);
    assert(diag.ondemand_reprobes == 1u);

    /* Wait past 500ms cooldown -> client Acquire MUST self-heal smoothly to OS4_HW(1) */
    usleep(550000);
    {
        struct dijun_cam_acquire_resp aresp{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp) == 0);
        assert(aresp.reserved == DIJUN_CAM_BACKEND_OS4_HW);
    }
    srv.GetWorkerWatchdogDiag(&diag);
    assert(diag.generation == 11u);
    assert(diag.worker_state == 2);
    assert(diag.backend == DIJUN_CAM_BACKEND_OS4_HW);
    assert(diag.ondemand_reprobes == 2u);
    assert(diag.degraded_retries == 0u);
    assert(strcmp(diag.last_trigger, "client_acquire") == 0);

    /* Deliver a live non-black hardware ISP frame after self-heal */
    assert(cli.ConfigureStreams(640u, 480u, 640u, 480u, false) == 0);
    const uint32_t fsz = 640u * 480u * 3u / 2u;
    int mfd = create_memfd_sized("c4_heal", fsz);
    int efd = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
    assert(efd >= 0);
    int out_dmabuf = -1, out_fence = -1;
    struct dijun_cam_frame_meta fmeta{};
    assert(cli.QueueFrameZeroCopy(1u, 640u, 480u, fsz, mfd, efd, &out_dmabuf, &out_fence, &fmeta) == 0);
    if (out_fence >= 0) close(out_fence);
    assert(out_dmabuf >= 0);
    void *fp = mmap(nullptr, 256u, PROT_READ, MAP_SHARED, out_dmabuf, 0);
    assert(fp != MAP_FAILED);
    const auto *fb = static_cast<const uint8_t *>(fp);
    bool non_black = false;
    for (size_t k = 0; k < 256u; ++k) {
        if (fb[k] != 0u && fb[k] != 16u && fb[k] != 128u) {
            non_black = true;
            break;
        }
    }
    munmap(fp, 256u);
    close(out_dmabuf);
    close(mfd);
    close(efd);
    assert(non_black);

    assert(cli.ReleaseSession() == 0);
    cli.Disconnect();

    __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
    pthread_join(tid, nullptr);
    (void)unlink(sum.c_str());
    (void)unlink((sock + ".lock").c_str());
    clear_mock_env();

    printf("[CAM-WD-4] PASS: 8 retries exhausted, cooldown suppressed storm, Enum + Acquire self-healed to OS4_HW(1)\n");
}

/* Case 5: sensor.v1 socket readiness edge triggers reprobe & self-heal (cooldown protected) */
void test_case5_sensor_socket_ready_triggers_reprobe(
    const std::string &mock_so, const std::string &work_dir)
{
    clear_mock_env();
    const std::string sock = work_dir + "/c5.sock";
    const std::string sensor_sock = work_dir + "/sensor.v1";
    const std::string cap = work_dir + "/c5_caps";
    const std::string sum = work_dir + "/c5_sum.txt";
    mkdir(cap.c_str(), 0755);
    (void)unlink(sensor_sock.c_str());

    /* Fast path into locked DEGRADED_SW: 4 crashes -> worker_crash_fallback (streak=4) */
    const std::string abort_flag = work_dir + "/c5_abort.flag";
    write_empty_file(abort_flag);
    setenv("DIJUN_MOCK_ABORT_WHILE_FILE_EXISTS", abort_flag.c_str(), 1);
    setenv("DIJUN_SENSOR_SOCKET_PATH", sensor_sock.c_str(), 1);
    setenv("DIJUN_CAM_REPROBE_COOLDOWN_MS", "350", 1);
    setenv("DIJUN_CAM_HOST_SUMMARY_PATH", sum.c_str(), 1);

    DijunCamServerCore srv;
    struct dijun_os4_probe_cfg cfg{};
    cfg.provider_so_path = mock_so.c_str();
    cfg.enable_hw_probe = 1u;
    cfg.require_xrisp_dev = 0u;
    cfg.skip_fork_preflight = 1u;
    srv.InitIsolatedWorker(&cfg, cap.c_str(), "/proc/self/exe");

    volatile sig_atomic_t stop = 0;
    ServerThreadCtx sctx{&srv, sock.c_str(), &stop};
    pthread_t tid = 0;
    const uint64_t t0 = now_mono_ms();
    assert(pthread_create(&tid, nullptr, run_server_thread, &sctx) == 0);
    wait_socket_ready(sock, 3000ULL);

    DijunCamServerCore::WorkerWatchdogDiag diag{};
    while (now_mono_ms() - t0 < 5000ULL) {
        srv.GetWorkerWatchdogDiag(&diag);
        if (diag.worker_state == 3 && diag.crash_streak >= 4u && diag.worker_pid == 0) {
            break;
        }
        usleep(20000);
    }
    assert(diag.worker_state == 3);
    assert(strcmp(diag.reason, "worker_crash_fallback") == 0);
    assert(diag.sensor_sock_ready == 0u);
    const uint32_t gen_before = diag.generation;

    /* Switch mock back to healthy via file unlink (zero setenv/unsetenv race under TSan)
     * and create sensor.v1 DURING cooldown -> must defer, then fire once after cooldown */
    assert(unlink(abort_flag.c_str()) == 0);
    const uint64_t t_edge = now_mono_ms();
    int sensor_fd = bind_dummy_unix_socket(sensor_sock);

    /* Immediately after creation (<150ms), should still be waiting for 350ms cooldown */
    usleep(120000);
    srv.GetWorkerWatchdogDiag(&diag);
    assert(diag.generation == gen_before);

    /* Once cooldown elapses, pending sensor_ready edge MUST auto-heal to OS4_HW(1) with ZERO client IPC */
    bool healed = false;
    while (now_mono_ms() - t_edge < 3000ULL) {
        srv.GetWorkerWatchdogDiag(&diag);
        if (diag.worker_state == 2 && diag.backend == DIJUN_CAM_BACKEND_OS4_HW) {
            healed = true;
            break;
        }
        usleep(20000);
    }
    assert(healed);
    assert(diag.generation == gen_before + 1u);
    assert(diag.ondemand_reprobes == 1u);
    assert(diag.sensor_sock_ready == 1u);
    assert(strcmp(diag.last_trigger, "sensor_ready") == 0);

    std::string stxt = read_text_file(sum);
    assert(stxt.find("last_trigger=sensor_ready\n") != std::string::npos);
    assert(stxt.find("sensor_sock_ready=1\n") != std::string::npos);
    assert(stxt.find("backend=OS4_HW(1)\n") != std::string::npos);

    close(sensor_fd);
    (void)unlink(sensor_sock.c_str());

    __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
    pthread_join(tid, nullptr);
    (void)unlink(sum.c_str());
    (void)unlink((sock + ".lock").c_str());
    clear_mock_env();

    printf("[CAM-WD-5] PASS: sensor.v1 readiness edge deferred through cooldown and self-healed to OS4_HW(1)\n");
}

/* Case 6: Multi-threaded concurrency under TSan (zero data races, zero deadlocks) */
struct RaceWorkerCtx {
    DijunCamServerCore *srv;
    const char *sock_path;
    int tid_idx;
    int errors;
};

void *race_worker_fn(void *arg)
{
    auto *rc = static_cast<RaceWorkerCtx *>(arg);
    for (int i = 0; i < 60; ++i) {
        auto trig = (i % 3 == 0)
                        ? DijunCamServerCore::ReprobeTrigger::kClientAcquire
                        : ((i % 3 == 1)
                               ? DijunCamServerCore::ReprobeTrigger::kClientEnum
                               : DijunCamServerCore::ReprobeTrigger::kSensorReady);
        (void)rc->srv->TryRequestOnDemandReprobe(trig);
        DijunCamServerCore::WorkerWatchdogDiag d{};
        rc->srv->GetWorkerWatchdogDiag(&d);
        if (d.stage_budget_ms < d.probe_timeout_ms) {
            rc->errors++;
        }
        (void)rc->srv->PublishHostSummary(nullptr);
        if (i % 15 == 0 && rc->tid_idx < 4) {
            DijunCamClientSession cli;
            if (cli.Connect(rc->sock_path) == 0) {
                struct dijun_cam_enum_resp eresp{};
                if (cli.EnumCameras(&eresp) != 0) {
                    rc->errors++;
                }
                /* Also stress Acquire/Release (Route A & Route B) concurrently with cross-thread
                 * TryRequestOnDemandReprobe so TSan verifies active_route_/worker_state_ sync. */
                const uint32_t route = ((i / 15 + rc->tid_idx) % 4 == 0)
                                           ? DIJUN_CAM_ROUTE_ANCO_B
                                           : DIJUN_CAM_ROUTE_HMOS_A;
                struct dijun_cam_acquire_resp aresp{};
                int arc = cli.AcquireSession(route, "device/0", 0u, &aresp);
                if (arc == 0) {
                    (void)cli.ReleaseSession();
                } else if (arc != -EBUSY) {
                    rc->errors++;
                }
                cli.Disconnect();
            }
        }
        usleep(1000);
    }
    return nullptr;
}

void test_case6_multithread_tsan_concurrency(
    const std::string &mock_so, const std::string &work_dir)
{
    clear_mock_env();
    const std::string sock = work_dir + "/c6.sock";
    const std::string cap = work_dir + "/c6_caps";
    const std::string sum = work_dir + "/c6_sum.txt";
    const std::string abort_flag = work_dir + "/c6_abort.flag";
    mkdir(cap.c_str(), 0755);
    write_empty_file(abort_flag);

    setenv("DIJUN_MOCK_ABORT_WHILE_FILE_EXISTS", abort_flag.c_str(), 1);
    setenv("DIJUN_CAM_REPROBE_COOLDOWN_MS", "40", 1);
    setenv("DIJUN_CAM_HOST_SUMMARY_PATH", sum.c_str(), 1);

    DijunCamServerCore srv;
    struct dijun_os4_probe_cfg cfg{};
    cfg.provider_so_path = mock_so.c_str();
    cfg.enable_hw_probe = 1u;
    cfg.require_xrisp_dev = 0u;
    cfg.skip_fork_preflight = 1u;
    srv.InitIsolatedWorker(&cfg, cap.c_str(), "/proc/self/exe");

    volatile sig_atomic_t stop = 0;
    ServerThreadCtx sctx{&srv, sock.c_str(), &stop};
    pthread_t srv_tid = 0;
    assert(pthread_create(&srv_tid, nullptr, run_server_thread, &sctx) == 0);
    wait_socket_ready(sock, 3000ULL);

    /* Wait briefly for crash_fallback */
    const uint64_t t0 = now_mono_ms();
    DijunCamServerCore::WorkerWatchdogDiag diag{};
    while (now_mono_ms() - t0 < 4000ULL) {
        srv.GetWorkerWatchdogDiag(&diag);
        if (diag.worker_state == 3 && diag.crash_streak >= 4u) {
            break;
        }
        usleep(15000);
    }
    assert(unlink(abort_flag.c_str()) == 0);

    constexpr int kThreads = 8;
    pthread_t tids[kThreads]{};
    RaceWorkerCtx rctx[kThreads]{};
    for (int t = 0; t < kThreads; ++t) {
        rctx[t] = {&srv, sock.c_str(), t, 0};
        assert(pthread_create(&tids[t], nullptr, race_worker_fn, &rctx[t]) == 0);
    }
    for (int t = 0; t < kThreads; ++t) {
        pthread_join(tids[t], nullptr);
        assert(rctx[t].errors == 0);
    }

    __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
    pthread_join(srv_tid, nullptr);
    (void)unlink(sum.c_str());
    (void)unlink((sock + ".lock").c_str());
    clear_mock_env();

    printf("[CAM-WD-6] PASS: 8-thread x 60-round concurrent reprobe/diag/summary + clients (0 errors, TSan clean)\n");
}

/* Case 7: Atomic 0644 summary write rejects symlink, FIFO, dir, symlink parent, dotdot & enforces 0644 */
void test_case7_summary_atomic_write_security(const std::string &work_dir)
{
    const std::string sdir = work_dir + "/c7_sec";
    mkdir(sdir.c_str(), 0755);

    const mode_t old_um = umask(0077);
    const std::string good = sdir + "/cam_host_summary.txt";
    const char *sample = "version=1\nbackend=OS4_HW(1)\n";
    int err = -1;
    assert(DijunCamServerCore::AtomicWriteReadOnlyFile0644(good.c_str(), sample, strlen(sample), &err));
    assert(err == 0);
    umask(old_um);

    struct stat st{};
    assert(lstat(good.c_str(), &st) == 0);
    assert(S_ISREG(st.st_mode));
    assert((st.st_mode & 0777) == 0644);
    assert(read_text_file(good) == sample);

    /* Ensure zero leftover temp files in sdir */
    DIR *d = opendir(sdir.c_str());
    assert(d != nullptr);
    int tmp_left = 0;
    struct dirent *ent = nullptr;
    while ((ent = readdir(d)) != nullptr) {
        if (strstr(ent->d_name, ".tmp.") != nullptr) {
            ++tmp_left;
        }
    }
    closedir(d);
    assert(tmp_left == 0);

    /* Symlink destination -> ELOOP, victim untouched */
    const std::string victim = sdir + "/victim.txt";
    const char *vdata = "KEEP_ME\n";
    assert(DijunCamServerCore::AtomicWriteReadOnlyFile0644(victim.c_str(), vdata, strlen(vdata), &err));
    const std::string sym_dst = sdir + "/sym_summary.txt";
    assert(symlink(victim.c_str(), sym_dst.c_str()) == 0);
    err = 0;
    assert(!DijunCamServerCore::AtomicWriteReadOnlyFile0644(sym_dst.c_str(), sample, strlen(sample), &err));
    assert(err == ELOOP);
    assert(read_text_file(victim) == vdata);

    /* FIFO destination -> EINVAL and strictly non-blocking */
    const std::string fifo_dst = sdir + "/fifo_summary.txt";
    assert(mkfifo(fifo_dst.c_str(), 0644) == 0);
    err = 0;
    const uint64_t tf0 = now_mono_ms();
    assert(!DijunCamServerCore::AtomicWriteReadOnlyFile0644(fifo_dst.c_str(), sample, strlen(sample), &err));
    assert(err == EINVAL);
    assert(now_mono_ms() - tf0 < 500ULL);

    /* Directory destination -> EINVAL */
    const std::string dir_dst = sdir + "/dir_summary";
    assert(mkdir(dir_dst.c_str(), 0755) == 0);
    err = 0;
    assert(!DijunCamServerCore::AtomicWriteReadOnlyFile0644(dir_dst.c_str(), sample, strlen(sample), &err));
    assert(err == EINVAL);

    /* Symlink parent directory (normal + trailing double-slash bypass attempt) -> ELOOP */
    const std::string sym_dir = work_dir + "/c7_sym_dir";
    assert(symlink(sdir.c_str(), sym_dir.c_str()) == 0);
    const std::string via_sym = sym_dir + "/x.txt";
    const std::string via_sym_dbl = sym_dir + "//x.txt";
    err = 0;
    assert(!DijunCamServerCore::AtomicWriteReadOnlyFile0644(via_sym.c_str(), sample, strlen(sample), &err));
    assert(err == ELOOP);
    err = 0;
    assert(!DijunCamServerCore::AtomicWriteReadOnlyFile0644(via_sym_dbl.c_str(), sample, strlen(sample), &err));
    assert(err == ELOOP);

    /* Intermediate symlink ancestor directory -> ELOOP */
    const std::string sub_dir = sdir + "/nested";
    assert(mkdir(sub_dir.c_str(), 0755) == 0);
    const std::string via_mid_sym = sym_dir + "/nested/x.txt";
    err = 0;
    assert(!DijunCamServerCore::AtomicWriteReadOnlyFile0644(via_mid_sym.c_str(), sample, strlen(sample), &err));
    assert(err == ELOOP);
    struct stat mid_st{};
    assert(lstat((sub_dir + "/x.txt").c_str(), &mid_st) != 0 && errno == ENOENT);

    /* Relative, dot, dotdot, NULL -> EINVAL */
    err = 0;
    assert(!DijunCamServerCore::AtomicWriteReadOnlyFile0644("rel/summary.txt", sample, strlen(sample), &err));
    assert(err == EINVAL);
    const std::string dotdot = sdir + "/../c7_sec/x.txt";
    err = 0;
    assert(!DijunCamServerCore::AtomicWriteReadOnlyFile0644(dotdot.c_str(), sample, strlen(sample), &err));
    assert(err == EINVAL);
    err = 0;
    assert(!DijunCamServerCore::AtomicWriteReadOnlyFile0644(nullptr, sample, strlen(sample), &err));
    assert(err == EINVAL);

    (void)rmdir(sub_dir.c_str());
    (void)unlink(sym_dir.c_str());
    (void)rmdir(dir_dst.c_str());
    (void)unlink(fifo_dst.c_str());
    (void)unlink(sym_dst.c_str());
    (void)unlink(victim.c_str());
    (void)unlink(good.c_str());
    (void)rmdir(sdir.c_str());

    printf("[CAM-WD-7] PASS: atomic 0644 summary writer rejects symlink/FIFO/dir/symlink-parent/mid-symlink/dotdot & honors umask\n");
}

/* Case 8: Crash-fallback on-demand reprobe failing or crashing MUST fire ONCE (zero 8x/4x storm),
 * plus cam.host.status enforces 0644 under umask(0077) and rejects symlink parent directory. */
void test_case8_crash_ondemand_no_storm_and_host_status_0644(
    const std::string &mock_so, const std::string &work_dir)
{
    /* 8A: 4 crashes -> cooldown -> switch to null_provider fail -> 1 Enum -> EXACTLY +1 spawn */
    for (int sub = 0; sub < 2; ++sub) {
        const bool switch_to_fail = (sub == 0);
        clear_mock_env();
        const std::string tag = switch_to_fail ? "c8a" : "c8b";
        const std::string sock = work_dir + "/" + tag + ".sock";
        const std::string cap = work_dir + "/" + tag + "_caps";
        const std::string abf = work_dir + "/" + tag + ".abort";
        const std::string flf = work_dir + "/" + tag + ".fail";
        const std::string sum = work_dir + "/" + tag + ".sum";
        const std::string hst = work_dir + "/" + tag + ".status";
        mkdir(cap.c_str(), 0755);
        write_empty_file(abf);

        setenv("DIJUN_MOCK_ABORT_WHILE_FILE_EXISTS", abf.c_str(), 1);
        if (switch_to_fail) {
            setenv("DIJUN_MOCK_FAIL_WHILE_FILE_EXISTS", flf.c_str(), 1);
        }
        setenv("DIJUN_CAM_REPROBE_COOLDOWN_MS", "900", 1);
        setenv("DIJUN_CAM_HOST_SUMMARY_PATH", sum.c_str(), 1);
        setenv("DIJUN_CAM_HOST_STATUS_FILE", hst.c_str(), 1);

        DijunCamServerCore srv;
        struct dijun_os4_probe_cfg cfg{};
        cfg.provider_so_path = mock_so.c_str();
        cfg.enable_hw_probe = 1u;
        cfg.require_xrisp_dev = 0u;
        cfg.skip_fork_preflight = 1u;
        srv.InitIsolatedWorker(&cfg, cap.c_str(), "/proc/self/exe");

        volatile sig_atomic_t stop = 0;
        ServerThreadCtx sctx{&srv, sock.c_str(), &stop};
        pthread_t tid = 0;
        const uint64_t t0 = now_mono_ms();
        assert(pthread_create(&tid, nullptr, run_server_thread, &sctx) == 0);
        wait_socket_ready(sock, 3000ULL);

        DijunCamServerCore::WorkerWatchdogDiag diag{};
        while (now_mono_ms() - t0 < 5000ULL) {
            srv.GetWorkerWatchdogDiag(&diag);
            if (diag.worker_state == 3 && diag.crash_streak == 4u && diag.worker_pid == 0) {
                break;
            }
            usleep(15000);
        }
        assert(diag.worker_state == 3 && diag.crash_streak == 4u && diag.degraded_retries == 0u);
        const uint32_t gen0 = diag.generation;

        if (switch_to_fail) {
            write_empty_file(flf);
            assert(unlink(abf.c_str()) == 0);
        }
        usleep(960000); /* Wait strictly past 900ms cooldown */

        DijunCamClientSession cli;
        assert(cli.Connect(sock.c_str()) == 0);
        struct dijun_cam_enum_resp er{};
        assert(cli.EnumCameras(&er) == 0);

        /* Wait for the single on-demand attempt to fail/crash, then stay inside 900ms cooldown */
        const uint64_t tf = now_mono_ms();
        while (now_mono_ms() - tf < 2000ULL) {
            srv.GetWorkerWatchdogDiag(&diag);
            if (diag.generation >= gen0 + 1u && diag.worker_state == 3 && diag.worker_pid == 0) {
                break;
            }
            usleep(15000);
        }
        usleep(600000); /* Still < 900ms cooldown: MUST NOT spawn any backoff or crash-restart! */
        srv.GetWorkerWatchdogDiag(&diag);
        assert(diag.generation == gen0 + 1u);
        assert(diag.ondemand_reprobes == 1u);
        assert(diag.degraded_retries == DijunCamServerCore::kInitialDegradedBackoffRetries);
        assert(diag.crash_streak == (switch_to_fail ? 4u : 5u));

        /* Now remove fault and wait past cooldown -> Acquire heals cleanly and resets counters */
        if (switch_to_fail) {
            (void)unlink(flf.c_str());
        } else {
            (void)unlink(abf.c_str());
        }
        usleep(420000);
        struct dijun_cam_acquire_resp ar{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &ar) == 0);
        assert(ar.reserved == DIJUN_CAM_BACKEND_OS4_HW);
        assert(cli.ReleaseSession() == 0);
        cli.Disconnect();

        srv.GetWorkerWatchdogDiag(&diag);
        assert(diag.worker_state == 2 && diag.backend == DIJUN_CAM_BACKEND_OS4_HW);
        assert(diag.crash_streak == 0u && diag.degraded_retries == 0u);

        __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
        pthread_join(tid, nullptr);
        (void)unlink(sum.c_str());
        (void)unlink(hst.c_str());
        (void)unlink((sock + ".lock").c_str());
        (void)rmdir(cap.c_str());
    }

    /* 8C: cam.host.status under umask(0077) MUST be 0644 on OS4_HW EVT_READY,
     * and os4_hal_bridge MUST refuse writing cam.host.status through a symlink parent dir. */
    clear_mock_env();
    const std::string sock_c = work_dir + "/c8c.sock";
    const std::string cap_c = work_dir + "/c8c_caps";
    const std::string hst_c = work_dir + "/c8c_host.status";
    const std::string real_d = work_dir + "/c8c_real";
    const std::string sym_d = work_dir + "/c8c_sym";
    mkdir(cap_c.c_str(), 0755);
    mkdir(real_d.c_str(), 0755);
    assert(symlink(real_d.c_str(), sym_d.c_str()) == 0);
    setenv("DIJUN_CAM_HOST_STATUS_FILE", hst_c.c_str(), 1);
    const mode_t old_um = umask(0077);
    {
        DijunCamServerCore srv;
        struct dijun_os4_probe_cfg cfg{};
        cfg.provider_so_path = mock_so.c_str();
        cfg.enable_hw_probe = 1u;
        cfg.require_xrisp_dev = 0u;
        cfg.skip_fork_preflight = 1u;
        srv.InitIsolatedWorker(&cfg, cap_c.c_str(), "/proc/self/exe");
        volatile sig_atomic_t stop = 0;
        ServerThreadCtx sctx{&srv, sock_c.c_str(), &stop};
        pthread_t tid = 0;
        assert(pthread_create(&tid, nullptr, run_server_thread, &sctx) == 0);
        wait_socket_ready(sock_c, 3000ULL);
        const uint64_t ts = now_mono_ms();
        DijunCamServerCore::WorkerWatchdogDiag diag{};
        while (now_mono_ms() - ts < 4000ULL) {
            srv.GetWorkerWatchdogDiag(&diag);
            if (diag.worker_state == 2) {
                break;
            }
            usleep(10000);
        }
        assert(diag.worker_state == 2);
        __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
        pthread_join(tid, nullptr);
    }
    umask(old_um);
    struct stat hst_st{};
    assert(lstat(hst_c.c_str(), &hst_st) == 0 && S_ISREG(hst_st.st_mode));
    assert((hst_st.st_mode & 0777) == 0644);
    assert(read_text_file(hst_c).find("backend=OS4_HW(1)") != std::string::npos);

    const std::string via_sym_hst = sym_d + "/cam.host.status";
    setenv("DIJUN_CAM_HOST_STATUS_FILE", via_sym_hst.c_str(), 1);
    {
        Os4HalBridge br;
        struct dijun_os4_probe_cfg cfg{};
        cfg.provider_so_path = mock_so.c_str();
        cfg.enable_hw_probe = 0u;
        br.Init(&cfg);
        br.Shutdown();
    }
    struct stat leak_st{};
    assert(lstat((real_d + "/cam.host.status").c_str(), &leak_st) != 0 && errno == ENOENT);

    (void)unlink(hst_c.c_str());
    (void)unlink((sock_c + ".lock").c_str());
    (void)unlink(sym_d.c_str());
    (void)rmdir(real_d.c_str());
    (void)rmdir(cap_c.c_str());
    clear_mock_env();

    printf("[CAM-WD-8] PASS: crash-fallback failed/crashing on-demand reprobe fires once (0 storm) & cam.host.status atomic 0644\n");
}

} // namespace

int main(int argc, char **argv)
{
    if (DijunCamServerCore::IsIspWorkerArgv(argc, argv)) {
        const char *hang = getenv("DIJUN_TEST_SILENT_HANG_WORKER");
        if (hang && hang[0] == '1') {
            for (;;) {
                pause();
            }
        }
        return DijunCamServerCore::RunIspWorkerMain(argc, argv);
    }

    if (argc < 3) {
        fprintf(stderr, "Usage: %s <mock_provider.so> <work_dir>\n", argv[0]);
        return 2;
    }

    char abs_work[PATH_MAX]{};
    const std::string mock_so = argv[1];
    std::string work_dir = argv[2];
    (void)mkdir(work_dir.c_str(), 0755);
    if (realpath(work_dir.c_str(), abs_work) != nullptr) {
        work_dir = abs_work;
    }

    const std::string diag_log = work_dir + "/diag.log";
    const std::string host_log = work_dir + "/host.log";
    const std::string active_state = work_dir + "/camera_active.state";
    setenv("DIJUN_CAM_DIAG_LOG", diag_log.c_str(), 1);
    setenv("DIJUN_CAM_HOST_LOG", host_log.c_str(), 1);
    setenv("DIJUN_CAMERA_ACTIVE_STATE_PATH", active_state.c_str(), 1);
    signal(SIGPIPE, SIG_IGN);

    const int fds_before = count_open_fds();
    assert(fds_before >= 0);

    test_budget_math_invariants();
    test_case7_summary_atomic_write_security(work_dir);
    test_case2_preflight_hang_timeout_and_reap(mock_so, work_dir);
    test_case3_main_init_hang_timeout_and_reap(mock_so, work_dir);
    test_case5_sensor_socket_ready_triggers_reprobe(mock_so, work_dir);
    test_case8_crash_ondemand_no_storm_and_host_status_0644(mock_so, work_dir);
    test_case6_multithread_tsan_concurrency(mock_so, work_dir);
    test_case1_real_11500ms_preflight_plus_5000ms_main_init(mock_so, work_dir);
    test_case4_exhaust_8_retries_cooldown_and_ondemand_heal(mock_so, work_dir);

    const int fds_after = count_open_fds();
    const int fd_delta = fds_after - fds_before;
    printf("[CAM-WD-FD] fds_before=%d fds_after=%d fd_delta=%d\n", fds_before, fds_after, fd_delta);
    assert(fd_delta == 0);

    printf("MOD05_CAM_WATCHDOG_SELFHEAL_ALL_PASS\n");
    return 0;
}
