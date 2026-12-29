/* SPDX-License-Identifier: Apache-2.0
 * test_histfix_p1_11_cam_reap.cpp - Adversarial test for P1-11 (migrated in Wave C4
 * from removed legacy isolated-worker bridge to active Layer-4 cam_provider_sidecar_ctrl):
 *   1. Bounded non-blocking WNOHANG reaping in CAM_PROV_STATE_STOPPING never hangs the
 *      event loop when a managed camera provider PID is wedged in kernel D-state.
 *   2. Production Fail-Closed anti-respawn guard NEVER fakes resident_procs==0 or clears
 *      live slot_pids[] on wedged PIDs, stays in STOPPING with exponential SIGKILL retry
 *      backoff, and blocks new ACQUIRE attempts (-EAGAIN) while the old PID is unreaped.
 *   3. Clean recovery on delayed reap (both normal exit status and ECHILD): unmounts
 *      isolated binderfs, transitions STOPPING -> IDLE (resident_procs == 0), and permits
 *      fresh ACQUIRE with fd_delta == 0.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "cam_provider_sidecar_ctrl.h"

#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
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

void write_stub_file(const char *path, const char *body, mode_t mode)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd >= 0) {
        (void)write(fd, body, strlen(body));
        (void)fchmod(fd, mode);
        close(fd);
    }
}

struct FakeAssets {
    char root[192]{};
    char sm[224]{};
    char vndsm[224]{};
    char alloc[224]{};
    char gcb[224]{};
    char prov[224]{};
    char hal_core[224]{};
    char mialgo[224]{};
    char plugins[224]{};
    char suite[224]{};
    char binderfs[224]{};
};

void setup_assets(FakeAssets *a, const char *base, const char *tag)
{
    snprintf(a->root, sizeof(a->root), "%s/p1_11_%s_%d", base, tag, (int)getpid());
    (void)mkdir(a->root, 0755);
    snprintf(a->sm, sizeof(a->sm), "%s/sm", a->root);
    snprintf(a->vndsm, sizeof(a->vndsm), "%s/vndsm", a->root);
    snprintf(a->alloc, sizeof(a->alloc), "%s/alloc", a->root);
    snprintf(a->gcb, sizeof(a->gcb), "%s/gcb", a->root);
    snprintf(a->prov, sizeof(a->prov), "%s/prov", a->root);
    snprintf(a->hal_core, sizeof(a->hal_core), "%s/hal.so", a->root);
    snprintf(a->mialgo, sizeof(a->mialgo), "%s/mialgo.so", a->root);
    snprintf(a->plugins, sizeof(a->plugins), "%s/plugins", a->root);
    snprintf(a->suite, sizeof(a->suite), "%s/suite", a->root);
    snprintf(a->binderfs, sizeof(a->binderfs), "%s/binderfs", a->root);
    (void)mkdir(a->plugins, 0755);
    (void)mkdir(a->suite, 0755);
    (void)mkdir(a->binderfs, 0755);
    write_stub_file(a->sm, "#!/bin/sh\n", 0755);
    write_stub_file(a->vndsm, "#!/bin/sh\n", 0755);
    write_stub_file(a->alloc, "#!/bin/sh\n", 0755);
    write_stub_file(a->gcb, "#!/bin/sh\n", 0755);
    write_stub_file(a->prov, "#!/bin/sh\n", 0755);
    write_stub_file(a->hal_core, "ELF", 0644);
    write_stub_file(a->mialgo, "ELF", 0644);
}

void cleanup_assets(const FakeAssets *a)
{
    (void)unlink(a->sm); (void)unlink(a->vndsm); (void)unlink(a->alloc);
    (void)unlink(a->gcb); (void)unlink(a->prov); (void)unlink(a->hal_core);
    (void)unlink(a->mialgo); (void)rmdir(a->plugins); (void)rmdir(a->suite);
    (void)rmdir(a->binderfs); (void)rmdir(a->root);
}

struct MockDStateEnv {
    uint64_t clock_ms = 1000ULL;
    pid_t next_pid = 42000;
    pid_t wedged_pid = -1;
    bool arm_wedge = true;
    std::atomic<int> wedged{1};
    std::atomic<int> return_echild{0};
    std::atomic<int> sigterm_count{0};
    std::atomic<int> sigkill_count{0};
    std::atomic<int> waitpid_calls{0};
    std::atomic<int> umount_calls{0};
    std::atomic<int> spawn_calls{0};
    bool dead_pids[16]{};
    pid_t spawned_pids[16]{};
    int spawned_cnt = 0;
};

uint64_t mock_now_ms(void *ctx)
{
    return static_cast<MockDStateEnv *>(ctx)->clock_ms;
}

void mock_sleep_ms(uint32_t ms, void *ctx)
{
    static_cast<MockDStateEnv *>(ctx)->clock_ms += ms;
}

int mock_mount(const char *, uint32_t *maj, void *)
{
    if (maj) *maj = 511u;
    return 0;
}

int mock_umount(const char *, void *ctx)
{
    static_cast<MockDStateEnv *>(ctx)->umount_calls.fetch_add(1, std::memory_order_relaxed);
    return 0;
}

pid_t mock_spawn(const struct cam_prov_spawn_req *req, void *ctx)
{
    auto *e = static_cast<MockDStateEnv *>(ctx);
    pid_t p = e->next_pid++;
    e->spawn_calls.fetch_add(1, std::memory_order_relaxed);
    if (e->spawned_cnt < 16) {
        e->spawned_pids[e->spawned_cnt] = p;
        e->dead_pids[e->spawned_cnt] = false;
        e->spawned_cnt++;
    }
    if (req->slot == CAM_SLOT_PROVIDER && e->arm_wedge && e->wedged_pid < 0) {
        e->wedged_pid = p;
    }
    return p;
}

int mock_probe(const char *, const char *, void *) { return 0; }

int mock_signal(pid_t pid, int sig, void *ctx)
{
    auto *e = static_cast<MockDStateEnv *>(ctx);
    if (sig == SIGTERM) e->sigterm_count.fetch_add(1, std::memory_order_relaxed);
    if (sig == SIGKILL) e->sigkill_count.fetch_add(1, std::memory_order_relaxed);
    for (int i = 0; i < e->spawned_cnt; ++i) {
        if (e->spawned_pids[i] == pid && pid != e->wedged_pid) {
            e->dead_pids[i] = true;
        }
    }
    return 0;
}

pid_t mock_waitpid_nb(pid_t pid, int *wstatus, void *ctx)
{
    auto *e = static_cast<MockDStateEnv *>(ctx);
    e->waitpid_calls.fetch_add(1, std::memory_order_relaxed);
    if (wstatus) *wstatus = 0;
    if (pid == e->wedged_pid) {
        if (e->wedged.load(std::memory_order_acquire) != 0) {
            return 0; /* Uninterruptible D-state */
        }
        if (e->return_echild.load(std::memory_order_acquire) != 0) {
            errno = ECHILD;
            return -1;
        }
        if (wstatus) *wstatus = 9;
        return pid;
    }
    for (int i = 0; i < e->spawned_cnt; ++i) {
        if (e->spawned_pids[i] == pid && e->dead_pids[i]) {
            if (wstatus) *wstatus = 0;
            return pid;
        }
    }
    return 0;
}

int mock_read_proc_stat(pid_t pid, char *out_state, char *out_wchan, size_t wchan_cap, void *ctx)
{
    auto *e = static_cast<MockDStateEnv *>(ctx);
    if (pid == e->wedged_pid && e->wedged.load(std::memory_order_acquire) != 0) {
        if (out_state) *out_state = 'D';
        if (out_wchan && wchan_cap > 0u) snprintf(out_wchan, wchan_cap, "xrisp_cmd_wait");
        return 0;
    }
    if (out_state) *out_state = 'S';
    if (out_wchan && wchan_cap > 0u) snprintf(out_wchan, wchan_cap, "ep_poll");
    return 0;
}

void mock_log_silent(const char *, void *) {}

void run_case(const char *tmp, const char *tag, bool use_echild)
{
    FakeAssets a{};
    setup_assets(&a, tmp, tag);

    struct cam_prov_config cfg{};
    cam_prov_config_init_defaults(&cfg);
    cfg.enable = true;
    cfg.backend_mode = CAM_PROV_MODE_AIDL_DUAL;
    cfg.isolate_mount_ns = false;
    cfg.require_mivi_plugins = false;
    cfg.require_gcb_probe = false;
    cfg.idle_timeout_ms = 50u;
    cfg.stop_grace_ms = 100u;
    cfg.start_timeout_ms = 500u;
    snprintf(cfg.binderfs_mount_dir, sizeof(cfg.binderfs_mount_dir), "%s", a.binderfs);
    snprintf(cfg.servicemanager_bin, sizeof(cfg.servicemanager_bin), "%s", a.sm);
    snprintf(cfg.vndservicemanager_bin, sizeof(cfg.vndservicemanager_bin), "%s", a.vndsm);
    snprintf(cfg.allocator_bin, sizeof(cfg.allocator_bin), "%s", a.alloc);
    snprintf(cfg.gcb_bin, sizeof(cfg.gcb_bin), "%s", a.gcb);
    snprintf(cfg.provider_bin, sizeof(cfg.provider_bin), "%s", a.prov);
    snprintf(cfg.hal_core_so, sizeof(cfg.hal_core_so), "%s", a.hal_core);
    snprintf(cfg.mialgo_so, sizeof(cfg.mialgo_so), "%s", a.mialgo);
    snprintf(cfg.mivi_plugins_dir, sizeof(cfg.mivi_plugins_dir), "%s", a.plugins);
    snprintf(cfg.mivi_suite_dir, sizeof(cfg.mivi_suite_dir), "%s", a.suite);

    MockDStateEnv env{};
    env.wedged.store(1);
    env.return_echild.store(use_echild ? 1 : 0);

    struct cam_prov_sys_ops ops{};
    ops.now_ms = mock_now_ms;
    ops.sleep_ms = mock_sleep_ms;
    ops.mount_binderfs = mock_mount;
    ops.umount_binderfs = mock_umount;
    ops.spawn_service = mock_spawn;
    ops.probe_aidl_service = mock_probe;
    ops.send_signal = mock_signal;
    ops.waitpid_nb = mock_waitpid_nb;
    ops.read_proc_stat = mock_read_proc_stat;
    ops.log_line = mock_log_silent;

    struct cam_prov_ctrl ctrl{};
    EXPECT(cam_prov_ctrl_init(&ctrl, &cfg, &ops, &env) == 0, "ctrl_init");

    uint64_t lid = 0ULL;
    struct cam_prov_snapshot snap{};
    EXPECT(cam_prov_ctrl_acquire(&ctrl, tag, &lid, &snap) == 0, "initial acquire READY");
    EXPECT(snap.state == CAM_PROV_STATE_READY && env.wedged_pid > 0, "provider spawned & READY");
    EXPECT(cam_prov_ctrl_release(&ctrl, lid) == 0, "release lease -> DRAINING");

    /* Trigger non-blocking Layer-4 reclaim */
    EXPECT(cam_prov_ctrl_begin_reclaim_nb(&ctrl, false) == 0, "begin_reclaim_nb enters STOPPING");
    env.clock_ms += 150ULL; /* past stop_grace_ms -> SIGKILL */
    (void)cam_prov_ctrl_tick(&ctrl);
    env.clock_ms += 600ULL; /* past first retry delay -> reclaim_stuck */
    (void)cam_prov_ctrl_tick(&ctrl);

    cam_prov_ctrl_get_snapshot(&ctrl, &snap);
    EXPECT(snap.state == CAM_PROV_STATE_STOPPING, "wedged D-state PID keeps state == STOPPING");
    EXPECT(snap.resident_procs == 1u && snap.slot_pids[CAM_SLOT_PROVIDER] == env.wedged_pid,
           "never fakes resident_procs == 0 while provider PID unreaped");
    EXPECT(env.sigkill_count.load() >= 1, "SIGKILL sent to wedged provider PID");
    EXPECT(env.waitpid_calls.load() >= 2, "WNOHANG polled multiple times");
    EXPECT(env.umount_calls.load() == 0, "binderfs NOT unmounted while provider still wedged");

    /* Anti-respawn guard: new acquire MUST be rejected (-EAGAIN) with zero new spawns */
    const int spawns_before = env.spawn_calls.load();
    uint64_t blocked_lid = 0ULL;
    bool pending = false;
    int brc = cam_prov_ctrl_begin_acquire_nb(&ctrl, "blocked_retry", false, &blocked_lid, &pending, &snap);
    EXPECT(brc == -EAGAIN && blocked_lid == 0ULL, "begin_acquire_nb blocked (-EAGAIN) while unreaped");
    EXPECT(cam_prov_ctrl_acquire(&ctrl, "blocked_sync", &blocked_lid, &snap) == -EAGAIN,
           "sync acquire blocked (-EAGAIN) once reclaim_stuck warned");
    EXPECT(env.spawn_calls.load() == spawns_before, "zero respawns while old PID unreaped");

    /* Release D-state: wedged PID exits (or ECHILD) -> tick cleanly reaps and transitions to IDLE */
    env.wedged.store(0, std::memory_order_release);
    (void)cam_prov_ctrl_tick(&ctrl);
    cam_prov_ctrl_get_snapshot(&ctrl, &snap);
    EXPECT(snap.state == CAM_PROV_STATE_IDLE, "reap clears STOPPING -> IDLE");
    EXPECT(snap.resident_procs == 0u && !snap.binderfs_mounted, "resident_procs == 0 & binderfs unmounted");
    EXPECT(env.umount_calls.load() == 1, "binderfs unmounted exactly once");

    /* Fresh acquire succeeds after clean reap */
    env.arm_wedge = false;
    env.wedged_pid = -1;
    uint64_t lid2 = 0ULL;
    EXPECT(cam_prov_ctrl_acquire(&ctrl, "post_reap_ok", &lid2, &snap) == 0 && lid2 > 0ULL,
           "fresh acquire succeeds cleanly after old PID reaped");
    EXPECT(cam_prov_ctrl_release(&ctrl, lid2) == 0, "release post_reap_ok");
    EXPECT(cam_prov_ctrl_reclaim_now(&ctrl, false) == 0, "final clean reclaim to 0 resident");

    cam_prov_ctrl_destroy(&ctrl);
    cleanup_assets(&a);
}

} /* namespace */

int main(int argc, char **argv)
{
    int fd0 = count_open_fds();
    EXPECT(fd0 >= 0, "baseline fd count");

    const char *home = getenv("HOME");
    char default_tmp[256];
    if (home && home[0]) {
        snprintf(default_tmp, sizeof(default_tmp), "%s/.cache/paeonia-tmp/cam-c4", home);
    } else {
        snprintf(default_tmp, sizeof(default_tmp), ".build_tmp/cam-c4");
    }
    const char *tmp = (argc > 1 && argv[1] && argv[1][0])
                          ? argv[1]
                          : ((getenv("TMPDIR") && getenv("TMPDIR")[0]) ? getenv("TMPDIR") : default_tmp);
    (void)mkdir(tmp, 0755);

    run_case(tmp, "exit_status", false);
    run_case(tmp, "echild", true);

    int fd1 = count_open_fds();
    int fd_delta = fd1 - fd0;
    EXPECT(fd_delta == 0, "fd_delta == 0");

    printf("test_histfix_p1_11_cam_reap: pass=%d fail=%d fd_delta=%d\n",
           g_pass, g_fail, fd_delta);
    return g_fail == 0 ? 0 : 1;
}
