/* SPDX-License-Identifier: Apache-2.0
 * test_r8_r10_cam_s1_provider_ctrl.c - Comprehensive 3-mode host sanitizer test
 * suite (normal / ASan+UBSan+LSan / TSan) for CAM-S1 isolated binderfs stock
 * Camera AIDL Provider controller & Layer-4 idle reclaim.
 *
 * Scenarios:
 *   T1: Config parser (defaults, real repo camera_provider.conf, symlink/NUL/
 *       path-traversal/unknown-key/range Fail-Closed rejection)
 *   T2: Preflight Fail-Closed matrix (disabled, missing provider/sm/hal_core/
 *       mialgo/MIVI plugins/suite -> 0 spawned procs, 0 binderfs mounts)
 *   T3: Isolated binderfs mount + stock provider + embedded/standalone
 *       aidlbgservice/postprocservice startup + delayed AIDL health probe +
 *       Layer-4 idle timeout automatic reclaim -> resident=0, binderfs=0
 *   T4: 16-thread concurrent single-flight coalescing under TSan (16 ACQUIREs
 *       -> exactly 1 binderfs mount & 1 start, 15 coalesced, clean release &
 *       reclaim)
 *   T5: Startup rollback on binderfs failure, AIDL probe timeout, premature
 *       provider crash, and saturating crash backoff arithmetic (overflow-safe)
 *   T6: Real fork/exec + AF_UNIX SOCK_SEQPACKET control socket E2E (STATUS,
 *       ACQUIRE, HEARTBEAT, peer disconnect auto-lease-reclaim, RECLAIM,
 *       SIGTERM/SIGKILL zero-zombie reap, strict fd_delta == 0)
 */
#define _GNU_SOURCE
#include "../src/cam_provider_sidecar_ctrl.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "[FAIL] %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, (msg), errno); } \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') cnt++;
    }
    closedir(d);
    return cnt;
}

static void write_file_mode(const char *path, const char *content, mode_t mode)
{
    (void)unlink(path);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd >= 0) {
        if (content && content[0]) {
            ssize_t w = write(fd, content, strlen(content));
            (void)w;
        }
        close(fd);
        (void)chmod(path, mode);
    }
}

/* ==================== Fake Asset Tree Helper ==================== */

struct fake_assets {
    char root[160];
    char binderfs[192];
    char sock[192];
    char provider[192];
    char sm[192];
    char vndsm[192];
    char alloc[192];
    char bg[192];
    char pp[192];
    char hal_core[192];
    char mialgo[192];
    char plugins_dir[192];
    char suite_dir[192];
};

static void setup_fake_assets(struct fake_assets *a, const char *base_dir, const char *tag, bool real_exec_sleep)
{
    memset(a, 0, sizeof(*a));
    snprintf(a->root, sizeof(a->root), "%s/%s", base_dir, tag);
    (void)mkdir(a->root, 0755);
    snprintf(a->binderfs, sizeof(a->binderfs), "%s/cam_binderfs", a->root);
    snprintf(a->sock, sizeof(a->sock), "%s/cam_provider.v1", a->root);
    snprintf(a->provider, sizeof(a->provider), "%s/provider-service", a->root);
    snprintf(a->sm, sizeof(a->sm), "%s/servicemanager", a->root);
    snprintf(a->vndsm, sizeof(a->vndsm), "%s/vndservicemanager", a->root);
    snprintf(a->alloc, sizeof(a->alloc), "%s/allocator-v2", a->root);
    snprintf(a->bg, sizeof(a->bg), "%s/aidlbgservice", a->root);
    snprintf(a->pp, sizeof(a->pp), "%s/postprocservice", a->root);
    snprintf(a->hal_core, sizeof(a->hal_core), "%s/libmicamera_hal_core.so", a->root);
    snprintf(a->mialgo, sizeof(a->mialgo), "%s/libmialgoengine.so", a->root);
    snprintf(a->plugins_dir, sizeof(a->plugins_dir), "%s/plugins", a->root);
    snprintf(a->suite_dir, sizeof(a->suite_dir), "%s/suite", a->root);

    (void)mkdir(a->plugins_dir, 0755);
    (void)mkdir(a->suite_dir, 0755);

    const char *script = real_exec_sleep ? "#!/bin/sh\ntrap 'exit 0' TERM INT\nsleep 30\n" : "#!/bin/sh\nexit 0\n";
    write_file_mode(a->provider, script, 0755);
    write_file_mode(a->sm, script, 0755);
    write_file_mode(a->vndsm, script, 0755);
    write_file_mode(a->alloc, script, 0755);
    write_file_mode(a->bg, script, 0755);
    write_file_mode(a->pp, script, 0755);
    write_file_mode(a->hal_core, "ELF_HAL_CORE_STUB", 0644);
    write_file_mode(a->mialgo, "ELF_MIALGO_STUB", 0644);

    for (unsigned i = 0; i < 26u; i++) {
        char p[240];
        snprintf(p, sizeof(p), "%s/com.xiaomi.plugin.%02u.so", a->plugins_dir, i);
        write_file_mode(p, "PLUG", 0644);
    }
    for (unsigned i = 0; i < 15u; i++) {
        char p[240];
        snprintf(p, sizeof(p), "%s/librcam.suite.%02u.so", a->suite_dir, i);
        write_file_mode(p, "SUITE", 0644);
    }
}

static void populate_cfg_from_assets(struct cam_prov_config *cfg, const struct fake_assets *a, bool standalone_aux)
{
    cam_prov_config_init_defaults(cfg);
    cfg->enable = true;
    cfg->backend_mode = CAM_PROV_MODE_AIDL_DUAL;
    cfg->idle_timeout_ms = 200u;
    cfg->start_timeout_ms = 1000u;
    cfg->stop_grace_ms = 200u;
    cfg->probe_interval_ms = 10u;
    cfg->backoff_base_ms = 100u;
    cfg->backoff_max_ms = 800u;
    snprintf(cfg->binderfs_mount_dir, sizeof(cfg->binderfs_mount_dir), "%s", a->binderfs);
    snprintf(cfg->control_sock_path, sizeof(cfg->control_sock_path), "%s", a->sock);
    snprintf(cfg->provider_bin, sizeof(cfg->provider_bin), "%s", a->provider);
    snprintf(cfg->servicemanager_bin, sizeof(cfg->servicemanager_bin), "%s", a->sm);
    snprintf(cfg->vndservicemanager_bin, sizeof(cfg->vndservicemanager_bin), "%s", a->vndsm);
    snprintf(cfg->allocator_bin, sizeof(cfg->allocator_bin), "%s", a->alloc);
    if (standalone_aux) {
        snprintf(cfg->aidlbgservice_bin, sizeof(cfg->aidlbgservice_bin), "%s", a->bg);
        snprintf(cfg->postprocservice_bin, sizeof(cfg->postprocservice_bin), "%s", a->pp);
        cfg->require_postproc_probe = true;
    }
    snprintf(cfg->hal_core_so, sizeof(cfg->hal_core_so), "%s", a->hal_core);
    snprintf(cfg->mialgo_so, sizeof(cfg->mialgo_so), "%s", a->mialgo);
    snprintf(cfg->mivi_plugins_dir, sizeof(cfg->mivi_plugins_dir), "%s", a->plugins_dir);
    snprintf(cfg->mivi_suite_dir, sizeof(cfg->mivi_suite_dir), "%s", a->suite_dir);
}

static void cleanup_fake_assets(const struct fake_assets *a)
{
    for (unsigned i = 0; i < 26u; i++) {
        char p[240];
        snprintf(p, sizeof(p), "%s/com.xiaomi.plugin.%02u.so", a->plugins_dir, i);
        (void)unlink(p);
    }
    for (unsigned i = 0; i < 15u; i++) {
        char p[240];
        snprintf(p, sizeof(p), "%s/librcam.suite.%02u.so", a->suite_dir, i);
        (void)unlink(p);
    }
    (void)rmdir(a->plugins_dir);
    (void)rmdir(a->suite_dir);
    (void)unlink(a->provider);
    (void)unlink(a->sm);
    (void)unlink(a->vndsm);
    (void)unlink(a->alloc);
    (void)unlink(a->bg);
    (void)unlink(a->pp);
    (void)unlink(a->hal_core);
    (void)unlink(a->mialgo);
    (void)unlink(a->sock);
    (void)rmdir(a->binderfs);
    (void)rmdir(a->root);
}

/* ==================== Deterministic Thread-Safe Mock Sys Ops ==================== */

struct mock_env {
    pthread_mutex_t mu;
    uint64_t clock_ms;
    int mount_calls;
    int umount_calls;
    int mount_rc;
    int spawn_calls;
    int spawn_fail_slot;
    int probe_calls;
    int probe_ready_after;
    bool probe_always_fail;
    int premature_dead_slot;
    bool ignore_sigterm;
    int sigterm_calls;
    int sigkill_calls;
    pid_t next_pid;
    struct {
        pid_t pid;
        bool alive;
        bool reaped;
        enum cam_prov_service_slot slot;
        bool isolate_mount_ns;
        bool has_ld_library_path;
        char ld_library_path[256];
        char bin_path[192];
        char arg1[192];
    } procs[32];
    size_t proc_cnt;
};

static void mock_env_init(struct mock_env *m)
{
    memset(m, 0, sizeof(*m));
    pthread_mutex_init(&m->mu, NULL);
    m->clock_ms = 1000ULL;
    m->spawn_fail_slot = -1;
    m->premature_dead_slot = -1;
    m->probe_ready_after = 1;
    m->next_pid = 40000;
}

static void mock_env_destroy(struct mock_env *m)
{
    pthread_mutex_destroy(&m->mu);
}

static uint64_t mock_now_ms(void *ctx)
{
    struct mock_env *m = (struct mock_env *)ctx;
    pthread_mutex_lock(&m->mu);
    uint64_t v = m->clock_ms;
    pthread_mutex_unlock(&m->mu);
    return v;
}

static void mock_sleep_ms(uint32_t ms, void *ctx)
{
    struct mock_env *m = (struct mock_env *)ctx;
    pthread_mutex_lock(&m->mu);
    m->clock_ms += (uint64_t)ms;
    pthread_mutex_unlock(&m->mu);
    /* Yield briefly so concurrent TSan threads interleave realistically */
    usleep(1000);
}

static int mock_mount_binderfs(const char *dir, uint32_t *out_major, void *ctx)
{
    (void)dir;
    struct mock_env *m = (struct mock_env *)ctx;
    pthread_mutex_lock(&m->mu);
    m->mount_calls++;
    int rc = m->mount_rc;
    pthread_mutex_unlock(&m->mu);
    if (rc == 0 && out_major) *out_major = 511u;
    return rc;
}

static int mock_umount_binderfs(const char *dir, void *ctx)
{
    (void)dir;
    struct mock_env *m = (struct mock_env *)ctx;
    pthread_mutex_lock(&m->mu);
    m->umount_calls++;
    pthread_mutex_unlock(&m->mu);
    return 0;
}

static pid_t mock_spawn_service(const struct cam_prov_spawn_req *req, void *ctx)
{
    struct mock_env *m = (struct mock_env *)ctx;
    pthread_mutex_lock(&m->mu);
    if (m->spawn_fail_slot == (int)req->slot) {
        pthread_mutex_unlock(&m->mu);
        return -ENOEXEC;
    }
    m->spawn_calls++;
    pid_t pid = m->next_pid++;
    if (m->proc_cnt < 32u) {
        m->procs[m->proc_cnt].pid = pid;
        m->procs[m->proc_cnt].alive = (m->premature_dead_slot != (int)req->slot);
        m->procs[m->proc_cnt].reaped = false;
        m->procs[m->proc_cnt].slot = req->slot;
        m->procs[m->proc_cnt].isolate_mount_ns = req->isolate_mount_ns;
        m->procs[m->proc_cnt].has_ld_library_path = (req->ld_library_path != NULL && req->ld_library_path[0] != '\0');
        snprintf(m->procs[m->proc_cnt].ld_library_path, sizeof(m->procs[m->proc_cnt].ld_library_path), "%s",
                 req->ld_library_path ? req->ld_library_path : "");
        snprintf(m->procs[m->proc_cnt].bin_path, sizeof(m->procs[m->proc_cnt].bin_path), "%s",
                 req->bin_path ? req->bin_path : "");
        snprintf(m->procs[m->proc_cnt].arg1, sizeof(m->procs[m->proc_cnt].arg1), "%s",
                 req->arg1 ? req->arg1 : "");
        m->proc_cnt++;
    }
    pthread_mutex_unlock(&m->mu);
    return pid;
}

static int mock_probe_aidl(const char *bdir, const char *name, void *ctx)
{
    (void)bdir;
    (void)name;
    struct mock_env *m = (struct mock_env *)ctx;
    pthread_mutex_lock(&m->mu);
    m->probe_calls++;
    bool fail = m->probe_always_fail;
    int calls = m->probe_calls;
    int need = m->probe_ready_after;
    pthread_mutex_unlock(&m->mu);
    if (fail) return -EAGAIN;
    return (calls >= need) ? 0 : -EAGAIN;
}

static int mock_send_signal(pid_t pid, int sig, void *ctx)
{
    struct mock_env *m = (struct mock_env *)ctx;
    pthread_mutex_lock(&m->mu);
    if (sig == SIGTERM) m->sigterm_calls++;
    if (sig == SIGKILL) m->sigkill_calls++;
    for (size_t i = 0; i < m->proc_cnt; i++) {
        if (m->procs[i].pid == pid) {
            if (sig == SIGKILL || (sig == SIGTERM && !m->ignore_sigterm)) {
                m->procs[i].alive = false;
            }
            break;
        }
    }
    pthread_mutex_unlock(&m->mu);
    return 0;
}

static pid_t mock_waitpid_nb(pid_t pid, int *wstatus, void *ctx)
{
    struct mock_env *m = (struct mock_env *)ctx;
    pthread_mutex_lock(&m->mu);
    for (size_t i = 0; i < m->proc_cnt; i++) {
        if (m->procs[i].pid == pid) {
            if (m->procs[i].reaped) {
                pthread_mutex_unlock(&m->mu);
                errno = ECHILD;
                return -1;
            }
            if (!m->procs[i].alive) {
                m->procs[i].reaped = true;
                if (wstatus) *wstatus = 0;
                pthread_mutex_unlock(&m->mu);
                return pid;
            }
            pthread_mutex_unlock(&m->mu);
            return 0;
        }
    }
    pthread_mutex_unlock(&m->mu);
    errno = ECHILD;
    return -1;
}

static void mock_log_silent(const char *msg, void *ctx)
{
    (void)msg;
    (void)ctx;
}

static struct cam_prov_sys_ops make_mock_ops(void)
{
    struct cam_prov_sys_ops ops;
    ops.now_ms = mock_now_ms;
    ops.sleep_ms = mock_sleep_ms;
    ops.mount_binderfs = mock_mount_binderfs;
    ops.umount_binderfs = mock_umount_binderfs;
    ops.spawn_service = mock_spawn_service;
    ops.probe_aidl_service = mock_probe_aidl;
    ops.send_signal = mock_send_signal;
    ops.waitpid_nb = mock_waitpid_nb;
    ops.log_line = mock_log_silent;
    return ops;
}

/* ==================== Tests ==================== */

static void test_t1_config_parser(const char *td, const char *bsp_root)
{
    struct cam_prov_config cfg;
    cam_prov_config_init_defaults(&cfg);
    CHECK(!cfg.enable, "T1 default enable=0 (dual-switch coexistence)");
    CHECK(cfg.legacy_os4_bridge_keep, "T1 default keeps legacy os4_hal_bridge");
    CHECK(cfg.backend_mode == CAM_PROV_MODE_LEGACY_RCI, "T1 default backend_mode=legacy_rci");

    if (bsp_root && bsp_root[0]) {
        char repo_conf[384];
        snprintf(repo_conf, sizeof(repo_conf), "%s/bsp/camera-daemon/configs/camera_provider.conf", bsp_root);
        CHECK(cam_prov_config_load_file(repo_conf, &cfg) == 0, "T1 load real repo camera_provider.conf");
        CHECK(!cfg.enable && cfg.legacy_os4_bridge_keep, "T1 repo conf preserves default legacy path");
        CHECK(cfg.isolate_mount_ns, "T1 repo conf enables private mount-ns binderfs isolation");
        CHECK(cfg.idle_timeout_ms == 30000u, "T1 repo conf idle_timeout_ms=30000");
    }

    char c_ok[192], c_sym[192], c_badk[192], c_trav[192], c_nul[192];
    snprintf(c_ok, sizeof(c_ok), "%s/ok.conf", td);
    snprintf(c_sym, sizeof(c_sym), "%s/sym.conf", td);
    snprintf(c_badk, sizeof(c_badk), "%s/badk.conf", td);
    snprintf(c_trav, sizeof(c_trav), "%s/trav.conf", td);
    snprintf(c_nul, sizeof(c_nul), "%s/nul.conf", td);

    write_file_mode(c_ok, "enable=1\nbackend_mode=aidl_dual\nisolate_mount_ns=0\nidle_timeout_ms=15000\n", 0644);
    (void)symlink(c_ok, c_sym);
    write_file_mode(c_badk, "enable=1\nunknown_knob=99\n", 0644);
    write_file_mode(c_trav, "enable=1\nprovider_bin=/vendor/../etc/passwd\n", 0644);

    int nfd = open(c_nul, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (nfd >= 0) {
        const char raw[] = "enable=1\0hidden=1\n";
        (void)write(nfd, raw, sizeof(raw) - 1u);
        close(nfd);
    }

    CHECK(cam_prov_config_load_file(c_ok, &cfg) == 0 && cfg.enable && !cfg.isolate_mount_ns && cfg.idle_timeout_ms == 15000u, "T1 valid conf loads");
    CHECK(cam_prov_config_load_file(c_sym, &cfg) < 0, "T1 symlink conf rejected");
    CHECK(cam_prov_config_load_file(c_badk, &cfg) < 0, "T1 unknown key rejected Fail-Closed");
    CHECK(cam_prov_config_load_file(c_trav, &cfg) < 0, "T1 path traversal rejected");
    CHECK(cam_prov_config_load_file(c_nul, &cfg) < 0, "T1 embedded NUL rejected");
    CHECK(!cam_prov_path_is_safe("../escape"), "T1 relative path unsafe");
    CHECK(!cam_prov_path_is_safe("/a/../b"), "T1 dotdot path unsafe");

    (void)unlink(c_ok); (void)unlink(c_sym); (void)unlink(c_badk); (void)unlink(c_trav); (void)unlink(c_nul);
}

static void test_t2_preflight_fail_closed(const char *td)
{
    struct fake_assets a;
    setup_fake_assets(&a, td, "t2", false);
    struct cam_prov_config cfg;
    populate_cfg_from_assets(&cfg, &a, false);

    struct cam_prov_preflight_report rep;
    CHECK(cam_prov_preflight_assets(&cfg, &rep) == 0 && rep.ok, "T2 full assets preflight PASS");
    CHECK(rep.mivi_plugin_count == 26u && rep.mivi_suite_count == 15u, "T2 exact plugin=26 suite=15 count");
    CHECK(rep.bgservice_mode == CAM_AUX_EMBEDDED_IN_PROVIDER, "T2 default bgservice embedded mode");

    /* Disabled -> Fail-Closed */
    cfg.enable = false;
    CHECK(cam_prov_preflight_assets(&cfg, &rep) == -EPERM && !rep.ok, "T2 disabled rejected");
    cfg.enable = true;

    /* Missing hal_core -> Fail-Closed with ZERO spawn and ZERO binderfs mount */
    (void)unlink(a.hal_core);
    struct mock_env m;
    mock_env_init(&m);
    struct cam_prov_sys_ops ops = make_mock_ops();
    struct cam_prov_ctrl ctrl;
    CHECK(cam_prov_ctrl_init(&ctrl, &cfg, &ops, &m) == 0, "T2 ctrl init");
    uint64_t lid = 0ULL;
    struct cam_prov_snapshot snap;
    CHECK(cam_prov_ctrl_acquire(&ctrl, "t2_missing_hal", &lid, &snap) == -ENOENT, "T2 missing hal_core rejects acquire");
    CHECK(lid == 0ULL && m.mount_calls == 0 && m.spawn_calls == 0, "T2 zero binderfs mount & zero spawn on missing asset");
    CHECK(snap.resident_procs == 0u && snap.preflight_reject_count == 1ULL, "T2 preflight reject counted");

    /* Restore hal_core, delete plugins below threshold -> Fail-Closed */
    write_file_mode(a.hal_core, "ELF_HAL_CORE_STUB", 0644);
    for (unsigned i = 0; i < 10u; i++) {
        char p[240];
        snprintf(p, sizeof(p), "%s/com.xiaomi.plugin.%02u.so", a.plugins_dir, i);
        (void)unlink(p);
    }
    CHECK(cam_prov_ctrl_acquire(&ctrl, "t2_low_mivi", &lid, &snap) == -ENOENT, "T2 insufficient MIVI plugins rejects acquire");
    CHECK(m.mount_calls == 0 && m.spawn_calls == 0, "T2 still zero spawn on low plugins");

    cam_prov_ctrl_destroy(&ctrl);
    mock_env_destroy(&m);
    cleanup_fake_assets(&a);
}

static void test_t3_lifecycle_and_idle_reclaim(const char *td)
{
    struct fake_assets a;
    setup_fake_assets(&a, td, "t3", false);
    struct cam_prov_config cfg;
    populate_cfg_from_assets(&cfg, &a, true); /* test standalone aidlbgservice + postprocservice too */

    struct mock_env m;
    mock_env_init(&m);
    m.probe_ready_after = 3; /* require 3 health probe cycles before READY */
    struct cam_prov_sys_ops ops = make_mock_ops();
    struct cam_prov_ctrl ctrl;
    CHECK(cam_prov_ctrl_init(&ctrl, &cfg, &ops, &m) == 0, "T3 init");

    uint64_t lid1 = 0ULL, lid2 = 0ULL;
    struct cam_prov_snapshot snap;
    CHECK(cam_prov_ctrl_acquire(&ctrl, "cam_a", &lid1, &snap) == 0, "T3 first acquire starts stack");
    CHECK(lid1 == 1ULL && snap.state == CAM_PROV_STATE_READY, "T3 state=READY");
    CHECK(snap.binderfs_mounted && snap.binderfs_major == 511u, "T3 isolated binderfs mounted");
    CHECK(snap.resident_procs == 6u, "T3 all 6 slots spawned (sm, vndsm, alloc, provider, bg, pp)");
    CHECK(snap.bgservice_mode == CAM_AUX_STANDALONE_PROCESS && snap.postproc_mode == CAM_AUX_STANDALONE_PROCESS, "T3 standalone aux modes");
    CHECK(m.mount_calls == 1 && m.probe_calls >= 3, "T3 single mount + delayed probe");

    /* Second acquire reuses live stack without respawning */
    CHECK(cam_prov_ctrl_acquire(&ctrl, "cam_b", &lid2, &snap) == 0, "T3 second acquire reuses");
    CHECK(lid2 == 2ULL && snap.active_leases == 2u && m.mount_calls == 1 && m.spawn_calls == 6, "T3 no duplicate spawn");
    CHECK(cam_prov_ctrl_heartbeat(&ctrl, lid1) == 0, "T3 heartbeat valid");
    CHECK(cam_prov_ctrl_reclaim_now(&ctrl, false) == -EBUSY, "T3 non-force reclaim refused while active");

    /* Release first lease: still active -> no reclaim */
    CHECK(cam_prov_ctrl_release(&ctrl, lid1) == 0, "T3 release lid1");
    CHECK(cam_prov_ctrl_release(&ctrl, lid1) == -ENOENT, "T3 double release rejected");
    CHECK(cam_prov_ctrl_tick(&ctrl) == 0, "T3 tick with active lease stays READY");

    /* Release second lease -> DRAINING, still alive before idle_timeout_ms */
    CHECK(cam_prov_ctrl_release(&ctrl, lid2) == 0, "T3 release lid2");
    cam_prov_ctrl_get_snapshot(&ctrl, &snap);
    CHECK(snap.state == CAM_PROV_STATE_DRAINING && snap.active_leases == 0u, "T3 enters DRAINING");
    m.clock_ms += 100ULL;
    CHECK(cam_prov_ctrl_tick(&ctrl) == 0, "T3 before idle timeout still warm");

    /* Advance past idle_timeout_ms (200ms) -> automatic Layer-4 reclaim to 0 resident! */
    m.clock_ms += 150ULL;
    CHECK(cam_prov_ctrl_tick(&ctrl) == 2, "T3 idle timeout triggers Layer-4 reclaim");
    cam_prov_ctrl_get_snapshot(&ctrl, &snap);
    CHECK(snap.state == CAM_PROV_STATE_IDLE && snap.resident_procs == 0u && !snap.binderfs_mounted, "T3 reclaimed to IDLE resident=0 binderfs=0");
    CHECK(snap.reclaim_count == 1ULL && m.umount_calls == 1 && m.sigterm_calls == 6, "T3 exact umount & SIGTERM count");

    /* Verify all 6 mock procs cleanly reaped (0 zombies) */
    bool all_reaped = true;
    for (size_t i = 0; i < m.proc_cnt; i++) {
        if (!m.procs[i].reaped) all_reaped = false;
    }
    CHECK(all_reaped, "T3 0 zombies after reclaim");

    /* Re-acquire after reclaim with vndservicemanager absent -> MUST fall back to servicemanager /dev/vndbinder! */
    (void)unlink(a.vndsm);
    m.ignore_sigterm = true;
    size_t prev_proc_cnt = m.proc_cnt;
    CHECK(cam_prov_ctrl_acquire(&ctrl, "cam_c", &lid1, &snap) == 0, "T3 re-acquire after reclaim");
    CHECK(snap.start_count == 2ULL && snap.resident_procs == 6u, "T3 second startup kept vndsm via servicemanager fallback");
    bool saw_vnd_fallback = false;
    bool all_isolated = true;
    for (size_t i = prev_proc_cnt; i < m.proc_cnt; i++) {
        if (!m.procs[i].isolate_mount_ns) all_isolated = false;
        if (m.procs[i].slot == CAM_SLOT_VNDSERVICEMANAGER &&
            strcmp(m.procs[i].bin_path, a.sm) == 0 &&
            strcmp(m.procs[i].arg1, "/dev/vndbinder") == 0) {
            saw_vnd_fallback = true;
        }
    }
    CHECK(saw_vnd_fallback, "T3 absent vndservicemanager falls back to servicemanager /dev/vndbinder");
    CHECK(all_isolated, "T3 all spawned services request private mount-ns binderfs isolation");
    CHECK(cam_prov_ctrl_release(&ctrl, lid1) == 0, "T3 release cam_c");
    CHECK(cam_prov_ctrl_reclaim_now(&ctrl, false) == 0, "T3 immediate reclaim SIGKILL fallback");
    cam_prov_ctrl_get_snapshot(&ctrl, &snap);
    CHECK(snap.resident_procs == 0u && m.sigkill_calls == 6, "T3 stubborn procs killed & reaped via SIGKILL");

    cam_prov_ctrl_destroy(&ctrl);
    mock_env_destroy(&m);
    cleanup_fake_assets(&a);
}

struct sf_worker_arg {
    struct cam_prov_ctrl *ctrl;
    int idx;
    int rc;
    uint64_t lease_id;
};

static void *sf_worker_fn(void *vp)
{
    struct sf_worker_arg *a = (struct sf_worker_arg *)vp;
    char tag[24];
    snprintf(tag, sizeof(tag), "thr_%02d", a->idx);
    a->rc = cam_prov_ctrl_acquire(a->ctrl, tag, &a->lease_id, NULL);
    return NULL;
}

static void test_t4_singleflight_concurrency_tsan(const char *td)
{
    struct fake_assets a;
    setup_fake_assets(&a, td, "t4", false);
    struct cam_prov_config cfg;
    populate_cfg_from_assets(&cfg, &a, false);

    struct mock_env m;
    mock_env_init(&m);
    m.probe_ready_after = 6; /* hold STARTING window open so concurrent callers collide */
    struct cam_prov_sys_ops ops = make_mock_ops();
    struct cam_prov_ctrl ctrl;
    CHECK(cam_prov_ctrl_init(&ctrl, &cfg, &ops, &m) == 0, "T4 init");

    enum { NTHR = 16 };
    pthread_t th[NTHR];
    struct sf_worker_arg args[NTHR];
    for (int i = 0; i < NTHR; i++) {
        args[i].ctrl = &ctrl;
        args[i].idx = i;
        args[i].rc = -1;
        args[i].lease_id = 0ULL;
        CHECK(pthread_create(&th[i], NULL, sf_worker_fn, &args[i]) == 0, "T4 pthread_create");
    }
    for (int i = 0; i < NTHR; i++) {
        (void)pthread_join(th[i], NULL);
        CHECK(args[i].rc == 0 && args[i].lease_id > 0ULL, "T4 concurrent acquire succeeded");
    }

    struct cam_prov_snapshot snap;
    cam_prov_ctrl_get_snapshot(&ctrl, &snap);
    CHECK(m.mount_calls == 1, "T4 single-flight mounted binderfs strictly ONCE across 16 threads");
    CHECK(snap.start_count == 1ULL, "T4 start_count strictly == 1");
    CHECK(snap.active_leases == (uint32_t)NTHR, "T4 all 16 leases tracked");
    CHECK(snap.singleflight_coalesced_count >= 1ULL, "T4 single-flight coalesced concurrent waiters");

    for (int i = 0; i < NTHR; i++) {
        CHECK(cam_prov_ctrl_release(&ctrl, args[i].lease_id) == 0, "T4 release lease");
    }
    CHECK(cam_prov_ctrl_reclaim_now(&ctrl, false) == 0, "T4 reclaim after 16 releases");
    cam_prov_ctrl_get_snapshot(&ctrl, &snap);
    CHECK(snap.resident_procs == 0u && !snap.binderfs_mounted, "T4 clean IDLE after TSan stress");

    cam_prov_ctrl_destroy(&ctrl);
    mock_env_destroy(&m);
    cleanup_fake_assets(&a);
}

static void test_t5_rollback_and_saturating_backoff(const char *td)
{
    /* Saturating uint64_t backoff arithmetic (zero overflow on huge failure counts) */
    CHECK(cam_prov_calc_backoff_ms(0u, 200u, 5000u) == 0ULL, "T5 backoff(0)==0");
    CHECK(cam_prov_calc_backoff_ms(1u, 200u, 5000u) == 200ULL, "T5 backoff(1)==200");
    CHECK(cam_prov_calc_backoff_ms(2u, 200u, 5000u) == 400ULL, "T5 backoff(2)==400");
    CHECK(cam_prov_calc_backoff_ms(3u, 200u, 5000u) == 800ULL, "T5 backoff(3)==800");
    CHECK(cam_prov_calc_backoff_ms(10u, 200u, 5000u) == 5000ULL, "T5 backoff capped at max");
    CHECK(cam_prov_calc_backoff_ms(UINT32_MAX, 200u, 5000u) == 5000ULL, "T5 backoff(UINT32_MAX) saturates safely");
    CHECK(cam_prov_calc_backoff_ms(5u, 500u, 100u) == 500ULL, "T5 max<base clamps to base");

    struct fake_assets a;
    setup_fake_assets(&a, td, "t5", false);
    struct cam_prov_config cfg;
    populate_cfg_from_assets(&cfg, &a, false);
    cfg.start_timeout_ms = 60u;

    /* 5A: AIDL health probe timeout -> atomic rollback + backoff */
    struct mock_env m;
    mock_env_init(&m);
    m.probe_always_fail = true;
    struct cam_prov_sys_ops ops = make_mock_ops();
    struct cam_prov_ctrl ctrl;
    CHECK(cam_prov_ctrl_init(&ctrl, &cfg, &ops, &m) == 0, "T5A init");
    struct cam_prov_snapshot snap;
    CHECK(cam_prov_ctrl_acquire(&ctrl, "t5a", NULL, &snap) == -ETIMEDOUT, "T5A probe timeout returns -ETIMEDOUT");
    CHECK(snap.resident_procs == 0u && !snap.binderfs_mounted && m.umount_calls == 1, "T5A rolled back all procs & unmounted binderfs");
    CHECK(snap.state == CAM_PROV_STATE_BACKOFF && snap.consec_failures == 1u, "T5A entered BACKOFF");
    CHECK(cam_prov_ctrl_acquire(&ctrl, "t5a_during_bo", NULL, &snap) == -EAGAIN, "T5A rejects acquire during backoff");

    /* 5B: Premature provider crash during startup -> immediate -ECHILD rollback */
    m.clock_ms += 1000ULL;
    m.probe_always_fail = false;
    m.premature_dead_slot = (int)CAM_SLOT_PROVIDER;
    CHECK(cam_prov_ctrl_acquire(&ctrl, "t5b", NULL, &snap) == -ECHILD, "T5B premature provider exit aborts with -ECHILD");
    CHECK(snap.resident_procs == 0u && !snap.binderfs_mounted, "T5B rolled back on crash");

    /* 5C: Mount failure -> zero spawn */
    m.clock_ms += 2000ULL;
    m.premature_dead_slot = -1;
    m.mount_rc = -EPERM;
    int prev_spawns = m.spawn_calls;
    CHECK(cam_prov_ctrl_acquire(&ctrl, "t5c", NULL, &snap) == -EPERM, "T5C mount failure propagates");
    CHECK(m.spawn_calls == prev_spawns && snap.resident_procs == 0u, "T5C zero spawn when mount fails");

    cam_prov_ctrl_destroy(&ctrl);
    mock_env_destroy(&m);
    cleanup_fake_assets(&a);
}

/* Real fork/exec + real AF_UNIX SOCK_SEQPACKET control server E2E */
static int e2e_mock_mount(const char *dir, uint32_t *maj, void *ctx)
{
    (void)ctx;
    (void)mkdir(dir, 0755);
    if (maj) *maj = 511u;
    return 0;
}

static int e2e_mock_umount(const char *dir, void *ctx)
{
    (void)ctx;
    (void)rmdir(dir);
    return 0;
}

static int e2e_mock_probe_ok(const char *dir, const char *name, void *ctx)
{
    (void)dir;
    (void)name;
    (void)ctx;
    return 0;
}

struct srv_thread_ctx {
    struct cam_prov_sock_server *srv;
    volatile int stop;
};

static void *srv_loop_fn(void *vp)
{
    struct srv_thread_ctx *sc = (struct srv_thread_ctx *)vp;
    while (!__atomic_load_n(&sc->stop, __ATOMIC_ACQUIRE)) {
        (void)cam_prov_sock_server_poll_once(sc->srv, 20);
    }
    return NULL;
}

static void test_t6_real_fork_and_socket_e2e(const char *td)
{
    struct fake_assets a;
    setup_fake_assets(&a, td, "t6", true);
    struct cam_prov_config cfg;
    populate_cfg_from_assets(&cfg, &a, false);
    cfg.isolate_mount_ns = false; /* unprivileged host test cannot unshare(CLONE_NEWNS) */
    cfg.idle_timeout_ms = 120u;
    cfg.stop_grace_ms = 500u;

    struct cam_prov_sys_ops ops;
    cam_prov_default_sys_ops(&ops);
    ops.mount_binderfs = e2e_mock_mount;
    ops.umount_binderfs = e2e_mock_umount;
    ops.probe_aidl_service = e2e_mock_probe_ok;
    ops.log_line = mock_log_silent;

    struct cam_prov_ctrl ctrl;
    CHECK(cam_prov_ctrl_init(&ctrl, &cfg, &ops, NULL) == 0, "T6 ctrl init (real fork/exec ops)");

    int lock_fd = -1;
    int lfd = cam_prov_open_listen_socket_locked(a.sock, false, &lock_fd);
    CHECK(lfd >= 0 && lock_fd >= 0, "T6 open AF_UNIX SOCK_SEQPACKET 0660 with flock");
    /* Duplicate bind while lock held MUST fail with -EADDRINUSE without hijacking socket */
    int dup_lock = -1;
    CHECK(cam_prov_open_listen_socket_locked(a.sock, false, &dup_lock) == -EADDRINUSE && dup_lock < 0,
          "T6 duplicate listen rejected by flock (-EADDRINUSE)");
    struct stat sst;
    CHECK(lstat(a.sock, &sst) == 0 && (sst.st_mode & 0777) == 0660, "T6 socket mode strictly 0660");

    struct cam_prov_sock_server srv;
    CHECK(cam_prov_sock_server_init_locked(&srv, &ctrl, lfd, true, lock_fd, a.sock) == 0, "T6 sock server init");

    struct srv_thread_ctx sctx = { .srv = &srv, .stop = 0 };
    pthread_t th;
    CHECK(pthread_create(&th, NULL, srv_loop_fn, &sctx) == 0, "T6 start server thread");

    /* 1. STATUS while idle -> resident=0 */
    char resp[256];
    CHECK(cam_prov_ctl_client_request(a.sock, "STATUS", resp, sizeof(resp), 2000u) == 0, "T6 STATUS idle");
    CHECK(strstr(resp, "OK STATE=IDLE") != NULL && strstr(resp, "resident=0") != NULL, "T6 idle resident=0");

    /* 2. Persistent peer connects, sends ACQUIRE -> real child processes spawned! */
    int cfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    CHECK(cfd >= 0, "T6 client socket");
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", a.sock);
    CHECK(connect(cfd, (struct sockaddr *)&addr, sizeof(addr)) == 0, "T6 client connect");
    const char *acq = "ACQUIRE cam_host";
    CHECK(send(cfd, acq, strlen(acq), MSG_NOSIGNAL) == (ssize_t)strlen(acq), "T6 send ACQUIRE");
    memset(resp, 0, sizeof(resp));
    ssize_t rn = recv(cfd, resp, sizeof(resp) - 1u, 0);
    CHECK(rn > 0 && strstr(resp, "OK READY lease=1") != NULL, "T6 received OK READY");

    struct cam_prov_snapshot snap;
    cam_prov_ctrl_get_snapshot(&ctrl, &snap);
    CHECK(snap.resident_procs == 4u && snap.slot_pids[CAM_SLOT_PROVIDER] > 1, "T6 real child processes alive");
    pid_t real_prov_pid = snap.slot_pids[CAM_SLOT_PROVIDER];
    CHECK(kill(real_prov_pid, 0) == 0, "T6 real provider pid exists in OS");

    /* 2B. Cross-peer unauthorized RELEASE of peer 1's bound lease MUST be rejected (-EACCES)! */
    CHECK(cam_prov_ctl_client_request(a.sock, "RELEASE 1", resp, sizeof(resp), 2000u) == 0, "T6 cross-peer RELEASE reply");
    CHECK(strstr(resp, "ERR -13 forbidden") != NULL, "T6 cross-peer release of bound lease denied (-EACCES)");

    /* 2C. Detached CLI lease (ACQUIRE_DETACHED) survives disconnect and releases via RELEASE <id> */
    CHECK(cam_prov_ctl_client_request(a.sock, "ACQUIRE_DETACHED cli_t6", resp, sizeof(resp), 2000u) == 0, "T6 ACQUIRE_DETACHED");
    CHECK(strstr(resp, "OK READY lease=2") != NULL, "T6 detached lease=2 granted");
    cam_prov_ctrl_get_snapshot(&ctrl, &snap);
    CHECK(snap.active_leases == 2u, "T6 detached lease persisted after client disconnect");
    CHECK(cam_prov_ctl_client_request(a.sock, "RELEASE 2", resp, sizeof(resp), 2000u) == 0, "T6 RELEASE 2");
    CHECK(strstr(resp, "OK RELEASED active=1") != NULL, "T6 detached lease=2 released cleanly");

    /* 3. Simulate abrupt client disconnect (close without RELEASE) -> auto-release + idle reclaim! */
    close(cfd);

    bool reclaimed = false;
    for (int wait_i = 0; wait_i < 60; wait_i++) {
        usleep(30000);
        cam_prov_ctrl_get_snapshot(&ctrl, &snap);
        if (snap.state == CAM_PROV_STATE_IDLE && snap.resident_procs == 0u && snap.reclaim_count >= 1ULL) {
            reclaimed = true;
            break;
        }
    }
    CHECK(reclaimed, "T6 peer disconnect auto-released lease and reclaimed real children to resident=0");
    CHECK(kill(real_prov_pid, 0) != 0 && errno == ESRCH, "T6 real provider process completely gone (0 zombies)");

    __atomic_store_n(&sctx.stop, 1, __ATOMIC_RELEASE);
    (void)pthread_join(th, NULL);
    cam_prov_sock_server_close(&srv);
    cam_prov_ctrl_destroy(&ctrl);
    {
        char lck[220];
        snprintf(lck, sizeof(lck), "%s.lock", a.sock);
        (void)unlink(lck);
    }
    cleanup_fake_assets(&a);
}

static void test_t7_binder_wire_crash_leases_and_nb_socket_singleflight(const char *td)
{
    /* 7A: Native Linux 6.18 Binder IServiceManager::checkService wire-format encoder & reply parser */
    uint8_t parcel[256];
    ssize_t plen = cam_prov_binder_build_check_service_parcel(CAM_PROV_AIDL_PROVIDER_NAME, parcel, sizeof(parcel));
    CHECK(plen > 64 && (plen % 4) == 0, "T7A checkService parcel built and 4-byte aligned");
    uint32_t w0 = 1u, w1 = 0u, w2 = 0u, desc_len = 0u;
    memcpy(&w0, parcel + 0, 4u);
    memcpy(&w1, parcel + 4, 4u);
    memcpy(&w2, parcel + 8, 4u);
    memcpy(&desc_len, parcel + 12, 4u);
    CHECK(w0 == 0u && w1 == 0xFFFFFFFFu && w2 == 0x53595354u, "T7A exact strictMode=0 workSource=-1 header='SYST'");
    CHECK(desc_len == 26u, "T7A exact android.os.IServiceManager UTF-16 len=26");
    CHECK(cam_prov_binder_build_check_service_parcel("", parcel, sizeof(parcel)) == -EINVAL, "T7A reject empty name");
    CHECK(cam_prov_binder_build_check_service_parcel("ok", parcel, 16u) == -EINVAL, "T7A reject undersized cap");

    /* Valid reply with BINDER_TYPE_HANDLE=7 */
    struct {
        int32_t exc;
        uint32_t hdr_type;
        uint32_t flags;
        uint64_t handle;
        uint64_t cookie;
    } __attribute__((packed)) rep_ok = { 0, 0x73682a85u, 0x17fu, 7ULL, 0ULL };
    uint64_t off_ok = 4ULL;
    uint32_t parsed_h = 0u;
    CHECK(cam_prov_binder_parse_check_service_reply((const uint8_t *)&rep_ok, sizeof(rep_ok), &off_ok, 1u, &parsed_h) == 0 && parsed_h == 7u,
          "T7A parse valid BINDER_TYPE_HANDLE reply -> FOUND handle=7");

    /* Null binder reply (service NOT registered) */
    rep_ok.hdr_type = 0x73622a85u;
    rep_ok.handle = 0ULL;
    rep_ok.cookie = 0ULL;
    CHECK(cam_prov_binder_parse_check_service_reply((const uint8_t *)&rep_ok, sizeof(rep_ok), &off_ok, 1u, &parsed_h) == -EAGAIN,
          "T7A parse null BINDER_TYPE_BINDER reply -> NOT FOUND (-EAGAIN)");

    /* Exception status != 0 */
    rep_ok.exc = -1;
    rep_ok.hdr_type = 0x73682a85u;
    rep_ok.handle = 7ULL;
    CHECK(cam_prov_binder_parse_check_service_reply((const uint8_t *)&rep_ok, sizeof(rep_ok), &off_ok, 1u, &parsed_h) == -EAGAIN,
          "T7A parse exception reply -> -EAGAIN");

    /* Out-of-bounds offset rejected safely */
    rep_ok.exc = 0;
    uint64_t off_bad = 200ULL;
    CHECK(cam_prov_binder_parse_check_service_reply((const uint8_t *)&rep_ok, sizeof(rep_ok), &off_bad, 1u, &parsed_h) == -EAGAIN,
          "T7A reject OOB binder offset");

    /* 7B: Private mount-ns helper validation & Fail-Closed on unsafe paths / unprivileged caller */
    CHECK(cam_prov_enter_isolated_binderfs_mount_ns("../bad", "/dev/binderfs") == -EINVAL, "T7B reject unsafe binderfs path");
    CHECK(cam_prov_enter_isolated_binderfs_mount_ns("/dev/binderfs", "/dev/binderfs") == 0, "T7B identical path no-op");
    if (geteuid() != 0u) {
        CHECK(cam_prov_enter_isolated_binderfs_mount_ns("/dev/cam_binderfs", "/dev/binderfs") < 0,
              "T7B unprivileged mount-ns fails closed");
    }

    /* 7C: Runtime crash clears stale leases so subsequent cycle still auto-reclaims! */
    struct fake_assets a;
    setup_fake_assets(&a, td, "t7", false);
    struct cam_prov_config cfg;
    populate_cfg_from_assets(&cfg, &a, false);
    cfg.idle_timeout_ms = 100u;
    cfg.probe_interval_ms = 10u;

    struct mock_env m;
    mock_env_init(&m);
    struct cam_prov_sys_ops ops = make_mock_ops();
    struct cam_prov_ctrl ctrl;
    CHECK(cam_prov_ctrl_init(&ctrl, &cfg, &ops, &m) == 0, "T7C init");

    uint64_t l1 = 0ULL, l2 = 0ULL;
    struct cam_prov_snapshot snap;
    CHECK(cam_prov_ctrl_acquire(&ctrl, "c1", &l1, &snap) == 0, "T7C acquire 1");
    CHECK(cam_prov_ctrl_acquire(&ctrl, "c2", &l2, &snap) == 0 && snap.active_leases == 2u, "T7C acquire 2");
    pid_t prov_pid = snap.slot_pids[CAM_SLOT_PROVIDER];
    CHECK(cam_prov_ctrl_on_child_reaped(&ctrl, prov_pid, 0), "T7C crash notification matched provider");
    cam_prov_ctrl_get_snapshot(&ctrl, &snap);
    CHECK(snap.state == CAM_PROV_STATE_BACKOFF && snap.active_leases == 0u && snap.resident_procs == 0u,
          "T7C crash invalidated all stale leases and tore down stack");

    /* After backoff expires, a single acquire+release MUST reach active=0 -> DRAINING -> IDLE */
    m.clock_ms += 1000ULL;
    uint64_t l3 = 0ULL;
    CHECK(cam_prov_ctrl_acquire(&ctrl, "c3", &l3, &snap) == 0 && snap.active_leases == 1u, "T7C recover acquire");
    CHECK(cam_prov_ctrl_release(&ctrl, l3) == 0, "T7C release recovered lease");
    m.clock_ms += 200ULL;
    CHECK(cam_prov_ctrl_tick(&ctrl) == 2, "T7C idle reclaim succeeds without stale lease leak");
    cam_prov_ctrl_get_snapshot(&ctrl, &snap);
    CHECK(snap.state == CAM_PROV_STATE_IDLE && snap.resident_procs == 0u, "T7C clean IDLE");

    /* 7D: Non-blocking socket single-flight coalescing + instant STATUS during STARTING + reclaim guard */
    m.probe_ready_after = 4;
    m.probe_calls = 0;
    int lfd = cam_prov_open_listen_socket(a.sock, false);
    CHECK(lfd >= 0, "T7D listen sock");
    struct cam_prov_sock_server srv;
    CHECK(cam_prov_sock_server_init(&srv, &ctrl, lfd, true, a.sock) == 0, "T7D sock srv init");

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", a.sock);

    int c1 = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    int c2 = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    int c3 = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    CHECK(connect(c1, (struct sockaddr *)&addr, sizeof(addr)) == 0 &&
          connect(c2, (struct sockaddr *)&addr, sizeof(addr)) == 0 &&
          connect(c3, (struct sockaddr *)&addr, sizeof(addr)) == 0, "T7D connect 3 clients");
    (void)send(c1, "ACQUIRE p1", 10, MSG_NOSIGNAL);
    (void)send(c2, "ACQUIRE p2", 10, MSG_NOSIGNAL);
    (void)send(c3, "STATUS", 6, MSG_NOSIGNAL);

    /* One non-blocking poll_once accepts all 3, enters STARTING, coalesces p2, and answers STATUS immediately! */
    (void)cam_prov_sock_server_poll_once(&srv, 0);
    (void)cam_prov_sock_server_poll_once(&srv, 0);
    char sresp[256];
    memset(sresp, 0, sizeof(sresp));
    ssize_t sr = recv(c3, sresp, sizeof(sresp) - 1u, MSG_DONTWAIT);
    CHECK(sr > 0 && strstr(sresp, "OK STATE=STARTING") != NULL, "T7D STATUS replies immediately during STARTING (zero freeze)");
    CHECK(cam_prov_ctrl_reclaim_now(&ctrl, false) == -EBUSY, "T7D non-force reclaim refused during STARTING");

    /* Step clock & non-blocking polls until probe becomes ready -> BOTH c1 and c2 receive OK READY! */
    char r1[256], r2[256];
    memset(r1, 0, sizeof(r1));
    memset(r2, 0, sizeof(r2));
    ssize_t n1 = -1, n2 = -1;
    for (int step = 0; step < 12 && (n1 <= 0 || n2 <= 0); step++) {
        m.clock_ms += 20ULL;
        (void)cam_prov_sock_server_poll_once(&srv, 0);
        if (n1 <= 0) n1 = recv(c1, r1, sizeof(r1) - 1u, MSG_DONTWAIT);
        if (n2 <= 0) n2 = recv(c2, r2, sizeof(r2) - 1u, MSG_DONTWAIT);
    }
    CHECK(n1 > 0 && strstr(r1, "OK READY ") != NULL && n2 > 0 && strstr(r2, "OK READY ") != NULL,
          "T7D both coalesced socket clients received async OK READY");
    cam_prov_ctrl_get_snapshot(&ctrl, &snap);
    CHECK(snap.active_leases == 2u && snap.singleflight_coalesced_count >= 1ULL,
          "T7D single-flight coalesced socket ACQUIREs with active=2");

    close(c1);
    close(c2);
    close(c3);
    cam_prov_sock_server_close(&srv);
    cam_prov_ctrl_destroy(&ctrl);
    mock_env_destroy(&m);
    cleanup_fake_assets(&a);
}

static void test_t8_orphan_reclaim_detached_send_fail_and_cmd_validation(const char *td)
{
    struct fake_assets a;
    setup_fake_assets(&a, td, "t8", false);
    struct cam_prov_config cfg;
    populate_cfg_from_assets(&cfg, &a, false);
    cfg.idle_timeout_ms = 100u;
    cfg.probe_interval_ms = 10u;

    struct mock_env m;
    mock_env_init(&m);
    struct cam_prov_sys_ops ops = make_mock_ops();
    struct cam_prov_ctrl ctrl;
    CHECK(cam_prov_ctrl_init(&ctrl, &cfg, &ops, &m) == 0, "T8 ctrl init");

    int lfd = cam_prov_open_listen_socket(a.sock, false);
    CHECK(lfd >= 0, "T8 listen sock");
    struct cam_prov_sock_server srv;
    CHECK(cam_prov_sock_server_init(&srv, &ctrl, lfd, true, a.sock) == 0, "T8 sock srv init");

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", a.sock);

    struct cam_prov_snapshot snap;

    /* 8A: All waiting clients disconnect during non-blocking STARTING -> orphan stack
     * MUST transition READY -> DRAINING -> IDLE (resident=0, binderfs=0), NEVER stall! */
    m.probe_ready_after = 4;
    m.probe_calls = 0;
    int cb = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    int cd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    CHECK(cb >= 0 && cd >= 0, "T8A client sockets");
    CHECK(connect(cb, (struct sockaddr *)&addr, sizeof(addr)) == 0 &&
          connect(cd, (struct sockaddr *)&addr, sizeof(addr)) == 0, "T8A connect 2 clients");
    (void)send(cb, "ACQUIRE orphan_b", 16, MSG_NOSIGNAL);
    (void)send(cd, "ACQUIRE_DETACHED orphan_d", 25, MSG_NOSIGNAL);

    (void)cam_prov_sock_server_poll_once(&srv, 0);
    (void)cam_prov_sock_server_poll_once(&srv, 0);
    cam_prov_ctrl_get_snapshot(&ctrl, &snap);
    CHECK(snap.state == CAM_PROV_STATE_STARTING && snap.active_leases == 0u,
          "T8A entered STARTING with 0 active leases");

    /* Disconnect ALL waiting clients before startup probes complete */
    close(cb);
    close(cd);
    (void)cam_prov_sock_server_poll_once(&srv, 0);

    /* Step probes until STARTING completes -> READY with active_leases == 0 */
    bool reached_ready = false;
    for (int step = 0; step < 12; step++) {
        m.clock_ms += 20ULL;
        (void)cam_prov_sock_server_poll_once(&srv, 0);
        cam_prov_ctrl_get_snapshot(&ctrl, &snap);
        if (snap.state == CAM_PROV_STATE_READY || snap.state == CAM_PROV_STATE_DRAINING) {
            reached_ready = true;
            break;
        }
    }
    CHECK(reached_ready && snap.active_leases == 0u && snap.start_count == 1ULL && ctrl.next_lease_id == 0ULL,
          "T8A startup finished with 0 leases allocated after all waiters disconnected");

    /* Next tick MUST move orphan READY(active=0) -> DRAINING and arm idle_since_ms */
    m.clock_ms += 20ULL;
    (void)cam_prov_sock_server_poll_once(&srv, 0);
    cam_prov_ctrl_get_snapshot(&ctrl, &snap);
    CHECK(snap.state == CAM_PROV_STATE_DRAINING && snap.active_leases == 0u && snap.idle_since_ms > 0ULL,
          "T8A orphan READY(active=0) automatically enters DRAINING");

    /* Advancing past idle_timeout_ms MUST reclaim stack to IDLE resident=0 */
    m.clock_ms += 150ULL;
    (void)cam_prov_sock_server_poll_once(&srv, 0);
    cam_prov_ctrl_get_snapshot(&ctrl, &snap);
    CHECK(snap.state == CAM_PROV_STATE_IDLE && snap.resident_procs == 0u &&
          !snap.binderfs_mounted && snap.reclaim_count == 1ULL,
          "T8A orphan stack automatically reclaimed to IDLE resident=0 binderfs=0");

    /* 8B-1: ACQUIRE_DETACHED send() failure in handle_peer_command (instant READY)
     * MUST immediately release detached lease (ZERO leak -> enters DRAINING -> IDLE)! */
    m.probe_ready_after = 1;
    m.probe_calls = 0;
    uint64_t lid_before_8b1 = ctrl.next_lease_id;
    int c_drop_imm = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    CHECK(c_drop_imm >= 0 && connect(c_drop_imm, (struct sockaddr *)&addr, sizeof(addr)) == 0,
          "T8B1 connect drop client");
    (void)send(c_drop_imm, "ACQUIRE_DETACHED drop_imm", 25, MSG_NOSIGNAL);
    /* Close BEFORE server processes request -> server recv() gets cmd, send() gets EPIPE! */
    close(c_drop_imm);
    (void)cam_prov_sock_server_poll_once(&srv, 0);
    (void)cam_prov_sock_server_poll_once(&srv, 0);
    cam_prov_ctrl_get_snapshot(&ctrl, &snap);
    CHECK(ctrl.next_lease_id == lid_before_8b1 + 1ULL &&
          snap.active_leases == 0u && snap.state == CAM_PROV_STATE_DRAINING,
          "T8B1 handle_peer_command allocated & immediately released detached lease on send() EPIPE");
    m.clock_ms += 150ULL;
    (void)cam_prov_sock_server_poll_once(&srv, 0);
    cam_prov_ctrl_get_snapshot(&ctrl, &snap);
    CHECK(snap.state == CAM_PROV_STATE_IDLE && snap.resident_procs == 0u && snap.reclaim_count == 2ULL,
          "T8B1 stack reclaimed after immediate detached send failure");

    /* 8B-2: ACQUIRE_DETACHED send() failure in flush_pending_acquire_peers (async STARTING->READY)
     * MUST immediately release detached lease (ZERO leak -> enters DRAINING -> IDLE)! */
    m.probe_ready_after = 3;
    m.probe_calls = 0;
    uint64_t lid_before_8b2 = ctrl.next_lease_id;
    int c_drop_async = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    CHECK(c_drop_async >= 0 && connect(c_drop_async, (struct sockaddr *)&addr, sizeof(addr)) == 0,
          "T8B2 connect async drop client");
    (void)send(c_drop_async, "ACQUIRE_DETACHED drop_async", 27, MSG_NOSIGNAL);
    (void)cam_prov_sock_server_poll_once(&srv, 0);
    (void)cam_prov_sock_server_poll_once(&srv, 0);
    cam_prov_ctrl_get_snapshot(&ctrl, &snap);
    CHECK(snap.state == CAM_PROV_STATE_STARTING, "T8B2 entered STARTING with awaiting detached peer");
    /* Shut down client read end so server keeps peer awaiting_acquire until flush send() fails with EPIPE */
    CHECK(shutdown(c_drop_async, SHUT_RD) == 0, "T8B2 shutdown(SHUT_RD) to force flush send() EPIPE");
    for (int step = 0; step < 10; step++) {
        m.clock_ms += 20ULL;
        (void)cam_prov_sock_server_poll_once(&srv, 0);
        cam_prov_ctrl_get_snapshot(&ctrl, &snap);
        if (snap.state == CAM_PROV_STATE_DRAINING || snap.state == CAM_PROV_STATE_IDLE) {
            break;
        }
    }
    close(c_drop_async);
    CHECK(ctrl.next_lease_id == lid_before_8b2 + 1ULL &&
          snap.active_leases == 0u && snap.state == CAM_PROV_STATE_DRAINING,
          "T8B2 flush_pending_acquire_peers allocated & released detached lease on send() EPIPE");
    m.clock_ms += 150ULL;
    (void)cam_prov_sock_server_poll_once(&srv, 0);
    cam_prov_ctrl_get_snapshot(&ctrl, &snap);
    CHECK(snap.state == CAM_PROV_STATE_IDLE && snap.resident_procs == 0u && snap.reclaim_count == 3ULL,
          "T8B2 stack reclaimed after async flush detached send failure");

    /* 8C: Strict RELEASE argument validation & exact HEARTBEAT command matching */
    m.probe_ready_after = 1;
    m.probe_calls = 0;
    int cv = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    CHECK(cv >= 0 && connect(cv, (struct sockaddr *)&addr, sizeof(addr)) == 0, "T8C connect valid client");

    char rbuf[256];
    ssize_t rn;

    (void)send(cv, "ACQUIRE p_valid", 15, MSG_NOSIGNAL);
    (void)cam_prov_sock_server_poll_once(&srv, 0);
    (void)cam_prov_sock_server_poll_once(&srv, 0);
    memset(rbuf, 0, sizeof(rbuf));
    rn = recv(cv, rbuf, sizeof(rbuf) - 1u, MSG_DONTWAIT);
    CHECK(rn > 0 && strstr(rbuf, "OK READY lease=") != NULL, "T8C bound lease acquired");

    /* Exact HEARTBEAT succeeds */
    (void)send(cv, "HEARTBEAT", 9, MSG_NOSIGNAL);
    (void)cam_prov_sock_server_poll_once(&srv, 0);
    memset(rbuf, 0, sizeof(rbuf));
    rn = recv(cv, rbuf, sizeof(rbuf) - 1u, MSG_DONTWAIT);
    CHECK(rn > 0 && strstr(rbuf, "OK ALIVE active=1") != NULL, "T8C exact HEARTBEAT accepted");

    /* Invalid HEARTBEAT suffixes MUST be rejected */
    const char *bad_hb_cmds[] = { "HEARTBEATfoo", "HEARTBEAT 1" };
    for (size_t i = 0; i < sizeof(bad_hb_cmds) / sizeof(bad_hb_cmds[0]); i++) {
        (void)send(cv, bad_hb_cmds[i], strlen(bad_hb_cmds[i]), MSG_NOSIGNAL);
        (void)cam_prov_sock_server_poll_once(&srv, 0);
        memset(rbuf, 0, sizeof(rbuf));
        rn = recv(cv, rbuf, sizeof(rbuf) - 1u, MSG_DONTWAIT);
        CHECK(rn > 0 && strstr(rbuf, "ERR -22 unknown_cmd") != NULL, "T8C malformed HEARTBEAT rejected with ERR -22");
    }

    /* Invalid RELEASE arguments MUST return ERR -22 and MUST NOT release caller's own bound lease */
    const char *bad_rel_cmds[] = {
        "RELEASE garbage",
        "RELEASE 0",
        "RELEASE 123abc",
        "RELEASE -1",
        "RELEASE +1",
        "RELEASE 99999999999999999999999999999"
    };
    for (size_t i = 0; i < sizeof(bad_rel_cmds) / sizeof(bad_rel_cmds[0]); i++) {
        (void)send(cv, bad_rel_cmds[i], strlen(bad_rel_cmds[i]), MSG_NOSIGNAL);
        (void)cam_prov_sock_server_poll_once(&srv, 0);
        memset(rbuf, 0, sizeof(rbuf));
        rn = recv(cv, rbuf, sizeof(rbuf) - 1u, MSG_DONTWAIT);
        CHECK(rn > 0 && strstr(rbuf, "ERR -22 invalid_lease") != NULL, "T8C invalid RELEASE arg rejected with ERR -22");
        cam_prov_ctrl_get_snapshot(&ctrl, &snap);
        CHECK(snap.active_leases == 1u && snap.state == CAM_PROV_STATE_READY,
              "T8C invalid RELEASE arg did NOT release caller bound lease");
    }

    /* RELEASEfoo MUST also be rejected without releasing bound lease */
    (void)send(cv, "RELEASEfoo", 10, MSG_NOSIGNAL);
    (void)cam_prov_sock_server_poll_once(&srv, 0);
    memset(rbuf, 0, sizeof(rbuf));
    rn = recv(cv, rbuf, sizeof(rbuf) - 1u, MSG_DONTWAIT);
    CHECK(rn > 0 && strstr(rbuf, "ERR -22 unknown_cmd") != NULL, "T8C RELEASEfoo rejected with ERR -22");

    /* Confirm bound lease survived all malformed commands and releases cleanly via bare RELEASE */
    (void)send(cv, "HEARTBEAT", 9, MSG_NOSIGNAL);
    (void)cam_prov_sock_server_poll_once(&srv, 0);
    memset(rbuf, 0, sizeof(rbuf));
    rn = recv(cv, rbuf, sizeof(rbuf) - 1u, MSG_DONTWAIT);
    CHECK(rn > 0 && strstr(rbuf, "OK ALIVE active=1") != NULL, "T8C bound lease still alive after invalid commands");

    (void)send(cv, "RELEASE", 7, MSG_NOSIGNAL);
    (void)cam_prov_sock_server_poll_once(&srv, 0);
    memset(rbuf, 0, sizeof(rbuf));
    rn = recv(cv, rbuf, sizeof(rbuf) - 1u, MSG_DONTWAIT);
    CHECK(rn > 0 && strstr(rbuf, "OK RELEASED active=0 state=DRAINING") != NULL,
          "T8C bare RELEASE cleanly released intact bound lease");

    close(cv);
    cam_prov_sock_server_close(&srv);
    cam_prov_ctrl_destroy(&ctrl);
    mock_env_destroy(&m);
    cleanup_fake_assets(&a);
}

struct flush_crash_ctx {
    struct mock_env *base;
    struct cam_prov_ctrl *ctrl;
    pid_t target_prov_pid;
    bool triggered;
};

static pid_t flush_crash_spawn(const struct cam_prov_spawn_req *req, void *ctx)
{
    struct flush_crash_ctx *fc = (struct flush_crash_ctx *)ctx;
    pid_t pid = mock_spawn_service(req, fc->base);
    if (req->slot == CAM_SLOT_PROVIDER && !fc->triggered) {
        fc->target_prov_pid = pid;
    }
    return pid;
}

static pid_t flush_crash_waitpid(pid_t pid, int *wstatus, void *ctx)
{
    struct flush_crash_ctx *fc = (struct flush_crash_ctx *)ctx;
    if (pid == fc->target_prov_pid && !fc->triggered &&
        fc->ctrl != NULL && fc->ctrl->state == CAM_PROV_STATE_READY) {
        fc->triggered = true;
        pthread_mutex_lock(&fc->base->mu);
        for (size_t i = 0; i < fc->base->proc_cnt; i++) {
            if (fc->base->procs[i].pid == pid) {
                fc->base->procs[i].alive = false;
                fc->base->procs[i].reaped = true;
                break;
            }
        }
        pthread_mutex_unlock(&fc->base->mu);
        if (wstatus) *wstatus = 0;
        return pid;
    }
    return mock_waitpid_nb(pid, wstatus, fc->base);
}

static uint64_t fc_now_ms(void *ctx) { return mock_now_ms(((struct flush_crash_ctx *)ctx)->base); }
static void fc_sleep_ms(uint32_t ms, void *ctx) { mock_sleep_ms(ms, ((struct flush_crash_ctx *)ctx)->base); }
static int fc_mount(const char *d, uint32_t *m, void *ctx) { return mock_mount_binderfs(d, m, ((struct flush_crash_ctx *)ctx)->base); }
static int fc_umount(const char *d, void *ctx) { return mock_umount_binderfs(d, ((struct flush_crash_ctx *)ctx)->base); }
static int fc_probe(const char *d, const char *n, void *ctx) { return mock_probe_aidl(d, n, ((struct flush_crash_ctx *)ctx)->base); }
static int fc_sig(pid_t p, int s, void *ctx) { return mock_send_signal(p, s, ((struct flush_crash_ctx *)ctx)->base); }

static void test_t9_stale_peer_lease_flush_recovery_dup_acq_backoff_and_framing(const char *td)
{
    struct fake_assets a;
    setup_fake_assets(&a, td, "t9", false);
    struct cam_prov_config cfg;
    populate_cfg_from_assets(&cfg, &a, false);
    cfg.idle_timeout_ms = 100u;
    cfg.probe_interval_ms = 10u;
    cfg.backoff_base_ms = 500u;
    cfg.backoff_max_ms = 2000u;

    struct mock_env m;
    mock_env_init(&m);
    struct cam_prov_sys_ops ops = make_mock_ops();
    struct cam_prov_ctrl ctrl;
    CHECK(cam_prov_ctrl_init(&ctrl, &cfg, &ops, &m) == 0, "T9 ctrl init");

    int lfd = cam_prov_open_listen_socket(a.sock, false);
    CHECK(lfd >= 0, "T9 listen sock");
    struct cam_prov_sock_server srv;
    CHECK(cam_prov_sock_server_init(&srv, &ctrl, lfd, true, a.sock) == 0, "T9 sock srv init");

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", a.sock);

    struct cam_prov_snapshot snap;
    char rbuf[256];
    ssize_t rn;

    /* 9A: Persistent peer stale bound lease after provider crash + non-force RECLAIM backoff guard */
    m.probe_ready_after = 1;
    m.probe_calls = 0;
    int cp = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    CHECK(cp >= 0 && connect(cp, (struct sockaddr *)&addr, sizeof(addr)) == 0, "T9A connect persistent peer");
    (void)send(cp, "ACQUIRE persist_a", 17, MSG_NOSIGNAL);
    (void)cam_prov_sock_server_poll_once(&srv, 0);
    (void)cam_prov_sock_server_poll_once(&srv, 0);
    memset(rbuf, 0, sizeof(rbuf));
    rn = recv(cp, rbuf, sizeof(rbuf) - 1u, MSG_DONTWAIT);
    CHECK(rn > 0 && strstr(rbuf, "OK READY lease=1") != NULL, "T9A initial bound lease=1 granted");

    /* Crash provider while persistent socket stays open */
    cam_prov_ctrl_get_snapshot(&ctrl, &snap);
    CHECK(cam_prov_ctrl_on_child_reaped(&ctrl, snap.slot_pids[CAM_SLOT_PROVIDER], 0), "T9A crash provider");
    cam_prov_ctrl_get_snapshot(&ctrl, &snap);
    CHECK(snap.state == CAM_PROV_STATE_BACKOFF && snap.active_leases == 0u, "T9A entered BACKOFF active=0");

    /* Non-force RECLAIM during BACKOFF MUST NOT bypass crash backoff cooldown! */
    (void)send(cp, "RECLAIM", 7, MSG_NOSIGNAL);
    (void)cam_prov_sock_server_poll_once(&srv, 0);
    memset(rbuf, 0, sizeof(rbuf));
    rn = recv(cp, rbuf, sizeof(rbuf) - 1u, MSG_DONTWAIT);
    CHECK(rn > 0 && strstr(rbuf, "OK BACKOFF resident=0") != NULL, "T9D RECLAIM reports OK BACKOFF");
    cam_prov_ctrl_get_snapshot(&ctrl, &snap);
    CHECK(snap.state == CAM_PROV_STATE_BACKOFF, "T9D non-force RECLAIM preserved BACKOFF cooldown");

    /* Persistent peer sends ACQUIRE while DEAD in BACKOFF -> MUST NOT fabricate OK READY lease=1! */
    (void)send(cp, "ACQUIRE persist_a", 17, MSG_NOSIGNAL);
    (void)cam_prov_sock_server_poll_once(&srv, 0);
    memset(rbuf, 0, sizeof(rbuf));
    rn = recv(cp, rbuf, sizeof(rbuf) - 1u, MSG_DONTWAIT);
    CHECK(rn > 0 && strstr(rbuf, "ERR -11 BACKOFF") != NULL, "T9A stale peer ACQUIRE rejected in BACKOFF (no fake OK READY)");

    /* Second crash scenario: Peer B recovers stack after backoff, then Peer A (still holding stale lease=2)
     * sends ACQUIRE -> MUST receive a real new lease so Peer B disconnect does NOT reclaim stack! */
    m.clock_ms += 1000ULL;
    m.probe_calls = 0;
    (void)send(cp, "ACQUIRE persist_a2", 18, MSG_NOSIGNAL);
    (void)cam_prov_sock_server_poll_once(&srv, 0);
    memset(rbuf, 0, sizeof(rbuf));
    rn = recv(cp, rbuf, sizeof(rbuf) - 1u, MSG_DONTWAIT);
    CHECK(rn > 0 && strstr(rbuf, "OK READY lease=2") != NULL, "T9A recovered persistent peer got fresh lease=2");

    /* Crash again, expire backoff, let Peer B recover with lease=3 */
    cam_prov_ctrl_get_snapshot(&ctrl, &snap);
    CHECK(cam_prov_ctrl_on_child_reaped(&ctrl, snap.slot_pids[CAM_SLOT_PROVIDER], 0), "T9A second crash");
    m.clock_ms += 2000ULL;
    m.probe_calls = 0;
    int cb2 = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    CHECK(cb2 >= 0 && connect(cb2, (struct sockaddr *)&addr, sizeof(addr)) == 0, "T9A connect peer B");
    (void)send(cb2, "ACQUIRE peer_b", 14, MSG_NOSIGNAL);
    (void)cam_prov_sock_server_poll_once(&srv, 0);
    (void)cam_prov_sock_server_poll_once(&srv, 0);
    memset(rbuf, 0, sizeof(rbuf));
    rn = recv(cb2, rbuf, sizeof(rbuf) - 1u, MSG_DONTWAIT);
    CHECK(rn > 0 && strstr(rbuf, "OK READY lease=3") != NULL, "T9A peer B recovered stack with lease=3");

    /* Peer A (with stale lease=2) sends ACQUIRE -> MUST get real lease=4 and bump active_leases to 2! */
    (void)send(cp, "ACQUIRE persist_a3", 18, MSG_NOSIGNAL);
    (void)cam_prov_sock_server_poll_once(&srv, 0);
    memset(rbuf, 0, sizeof(rbuf));
    rn = recv(cp, rbuf, sizeof(rbuf) - 1u, MSG_DONTWAIT);
    CHECK(rn > 0 && strstr(rbuf, "OK READY lease=4") != NULL, "T9A stale peer A re-acquired real lease=4");
    cam_prov_ctrl_get_snapshot(&ctrl, &snap);
    CHECK(snap.active_leases == 2u, "T9A active_leases == 2 after stale peer re-acquire");

    /* Peer B disconnects -> Peer A's live lease=4 MUST keep stack READY! */
    close(cb2);
    (void)cam_prov_sock_server_poll_once(&srv, 0);
    m.clock_ms += 300ULL;
    (void)cam_prov_sock_server_poll_once(&srv, 0);
    cam_prov_ctrl_get_snapshot(&ctrl, &snap);
    CHECK(snap.state == CAM_PROV_STATE_READY && snap.active_leases == 1u,
          "T9A Peer A real lease=4 kept stack alive after Peer B closed");

    /* 9E: Embedded NUL and oversized SEQPACKET framing rejected without breaking Peer A's lease */
    const char nul_cmd[] = "HEARTBEAT\0evil";
    (void)send(cp, nul_cmd, sizeof(nul_cmd) - 1u, MSG_NOSIGNAL);
    (void)cam_prov_sock_server_poll_once(&srv, 0);
    memset(rbuf, 0, sizeof(rbuf));
    rn = recv(cp, rbuf, sizeof(rbuf) - 1u, MSG_DONTWAIT);
    CHECK(rn > 0 && strstr(rbuf, "ERR -22 invalid_cmd") != NULL, "T9E embedded NUL datagram rejected");

    char huge_cmd[320];
    memset(huge_cmd, 'A', sizeof(huge_cmd));
    memcpy(huge_cmd, "ACQUIRE ", 8u);
    (void)send(cp, huge_cmd, sizeof(huge_cmd), MSG_NOSIGNAL);
    (void)cam_prov_sock_server_poll_once(&srv, 0);
    memset(rbuf, 0, sizeof(rbuf));
    rn = recv(cp, rbuf, sizeof(rbuf) - 1u, MSG_DONTWAIT);
    CHECK(rn > 0 && strstr(rbuf, "ERR -22 invalid_cmd") != NULL, "T9E oversized datagram rejected");
    CHECK(cam_prov_enter_isolated_binderfs_mount_ns("/dev/binderfs/", "/dev/binderfs") == 0,
          "T9E trailing slash same-path mount-ns is no-op");

    /* Crash once more, verify HEARTBEAT clears stale lease=4 cleanly */
    cam_prov_ctrl_get_snapshot(&ctrl, &snap);
    CHECK(cam_prov_ctrl_on_child_reaped(&ctrl, snap.slot_pids[CAM_SLOT_PROVIDER], 0), "T9A third crash");
    (void)send(cp, "HEARTBEAT", 9, MSG_NOSIGNAL);
    (void)cam_prov_sock_server_poll_once(&srv, 0);
    memset(rbuf, 0, sizeof(rbuf));
    rn = recv(cp, rbuf, sizeof(rbuf) - 1u, MSG_DONTWAIT);
    CHECK(rn > 0 && strstr(rbuf, "ERR -2 no_lease") != NULL, "T9A HEARTBEAT reports -ENOENT after crash");
    close(cp);
    (void)cam_prov_sock_server_poll_once(&srv, 0);
    CHECK(cam_prov_ctrl_reclaim_now(&ctrl, true) == 0, "T9D force reclaim resets BACKOFF to IDLE");
    cam_prov_ctrl_get_snapshot(&ctrl, &snap);
    CHECK(snap.state == CAM_PROV_STATE_IDLE, "T9D state is IDLE after force reclaim");

    /* 9C: Duplicate overlapping ACQUIRE/ACQUIRE_DETACHED on an already-awaiting peer +
     *     multi-peer flush where peer 0 send() fails (EPIPE) and peer 1 succeeds! */
    m.probe_ready_after = 4;
    m.probe_calls = 0;
    int cd_fail = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    int cb_ok = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    CHECK(cd_fail >= 0 && cb_ok >= 0 &&
          connect(cd_fail, (struct sockaddr *)&addr, sizeof(addr)) == 0 &&
          connect(cb_ok, (struct sockaddr *)&addr, sizeof(addr)) == 0, "T9C connect 2 peers");
    (void)send(cd_fail, "ACQUIRE_DETACHED fail_p0", 24, MSG_NOSIGNAL);
    (void)send(cb_ok, "ACQUIRE ok_p1", 13, MSG_NOSIGNAL);
    (void)cam_prov_sock_server_poll_once(&srv, 0);
    (void)cam_prov_sock_server_poll_once(&srv, 0);
    cam_prov_ctrl_get_snapshot(&ctrl, &snap);
    uint64_t coal_before = snap.singleflight_coalesced_count;

    /* Peer cb_ok sends duplicate ACQUIRE_DETACHED while already awaiting -> MUST return ERR -16! */
    (void)send(cb_ok, "ACQUIRE_DETACHED dup_overwrite", 30, MSG_NOSIGNAL);
    (void)cam_prov_sock_server_poll_once(&srv, 0);
    memset(rbuf, 0, sizeof(rbuf));
    rn = recv(cb_ok, rbuf, sizeof(rbuf) - 1u, MSG_DONTWAIT);
    CHECK(rn > 0 && strstr(rbuf, "ERR -16 acquire_pending") != NULL,
          "T9C duplicate ACQUIRE while awaiting rejected with ERR -16");
    cam_prov_ctrl_get_snapshot(&ctrl, &snap);
    CHECK(snap.singleflight_coalesced_count == coal_before,
          "T9C duplicate ACQUIRE did not inflate coalesced count");

    /* Break read end of cd_fail (peer 0) while keeping cb_ok (peer 1) healthy */
    CHECK(shutdown(cd_fail, SHUT_RD) == 0, "T9C shutdown peer 0 read end");
    memset(rbuf, 0, sizeof(rbuf));
    rn = -1;
    for (int step = 0; step < 12 && rn <= 0; step++) {
        m.clock_ms += 20ULL;
        (void)cam_prov_sock_server_poll_once(&srv, 0);
        rn = recv(cb_ok, rbuf, sizeof(rbuf) - 1u, MSG_DONTWAIT);
    }
    CHECK(rn > 0 && strstr(rbuf, "OK READY lease=") != NULL,
          "T9C peer 1 received OK READY despite peer 0 flush send() EPIPE");
    cam_prov_ctrl_get_snapshot(&ctrl, &snap);
    CHECK(snap.state == CAM_PROV_STATE_READY && snap.active_leases == 1u,
          "T9C peer 0 detached lease released on EPIPE, peer 1 bound lease kept stack READY");
    close(cd_fail);
    close(cb_ok);
    (void)cam_prov_sock_server_poll_once(&srv, 0);
    m.clock_ms += 200ULL;
    (void)cam_prov_sock_server_poll_once(&srv, 0);
    cam_prov_ctrl_get_snapshot(&ctrl, &snap);
    CHECK(snap.state == CAM_PROV_STATE_IDLE && snap.resident_procs == 0u,
          "T9C closing peer 1 (bound lease uncorrupted) reclaimed stack cleanly");

    cam_prov_sock_server_close(&srv);
    cam_prov_ctrl_destroy(&ctrl);

    /* 9B (P1-4): Provider dies right during flush_pending_acquire_peers ->
     * MUST NOT bypass BACKOFF cooldown! Both queued peers receive deterministic
     * ERR -10 (-ECHILD), NEVER ERR -11/-5; after backoff expires, fresh ACQUIRE succeeds. */
    struct mock_env m2;
    mock_env_init(&m2);
    m2.probe_ready_after = 3;
    struct cam_prov_ctrl ctrl2;
    struct flush_crash_ctx fc = {
        .base = &m2,
        .ctrl = &ctrl2,
        .target_prov_pid = -1,
        .triggered = false,
    };
    struct cam_prov_sys_ops fc_ops = {
        .now_ms = fc_now_ms,
        .sleep_ms = fc_sleep_ms,
        .mount_binderfs = fc_mount,
        .umount_binderfs = fc_umount,
        .spawn_service = flush_crash_spawn,
        .probe_aidl_service = fc_probe,
        .send_signal = fc_sig,
        .waitpid_nb = flush_crash_waitpid,
        .log_line = mock_log_silent,
    };
    CHECK(cam_prov_ctrl_init(&ctrl2, &cfg, &fc_ops, &fc) == 0, "T9B ctrl2 init");
    int lfd2 = cam_prov_open_listen_socket(a.sock, false);
    CHECK(lfd2 >= 0, "T9B listen2");
    struct cam_prov_sock_server srv2;
    CHECK(cam_prov_sock_server_init(&srv2, &ctrl2, lfd2, true, a.sock) == 0, "T9B srv2 init");

    int f1 = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    int f2 = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    CHECK(connect(f1, (struct sockaddr *)&addr, sizeof(addr)) == 0 &&
          connect(f2, (struct sockaddr *)&addr, sizeof(addr)) == 0, "T9B connect 2 peers");
    (void)send(f1, "ACQUIRE flush_p1", 16, MSG_NOSIGNAL);
    (void)send(f2, "ACQUIRE flush_p2", 16, MSG_NOSIGNAL);
    (void)cam_prov_sock_server_poll_once(&srv2, 0);

    char fr1[256], fr2[256];
    memset(fr1, 0, sizeof(fr1));
    memset(fr2, 0, sizeof(fr2));
    ssize_t fn1 = -1, fn2 = -1;
    for (int step = 0; step < 16 && (fn1 <= 0 || fn2 <= 0); step++) {
        m2.clock_ms += 20ULL;
        (void)cam_prov_sock_server_poll_once(&srv2, 0);
        if (fn1 <= 0) fn1 = recv(f1, fr1, sizeof(fr1) - 1u, MSG_DONTWAIT);
        if (fn2 <= 0) fn2 = recv(f2, fr2, sizeof(fr2) - 1u, MSG_DONTWAIT);
    }
    CHECK(fc.triggered, "T9B simulated provider death inside flush_pending_acquire_peers");
    CHECK(fn1 > 0 && strstr(fr1, "ERR -10 ") != NULL &&
          fn2 > 0 && strstr(fr2, "ERR -10 ") != NULL,
          "T9B both queued peers received deterministic ERR -10 (-ECHILD) with zero -11/-5");
    cam_prov_ctrl_get_snapshot(&ctrl2, &snap);
    CHECK(snap.state == CAM_PROV_STATE_BACKOFF && snap.consec_failures == 1u && snap.active_leases == 0u,
          "T9B runtime crash during flush enforced BACKOFF cooldown");

    /* After backoff expires, fresh ACQUIRE recovers cleanly */
    m2.clock_ms += 1000ULL;
    m2.probe_calls = 0;
    m2.probe_ready_after = 1;
    (void)send(f1, "ACQUIRE recover_f1", 18, MSG_NOSIGNAL);
    (void)cam_prov_sock_server_poll_once(&srv2, 0);
    memset(fr1, 0, sizeof(fr1));
    fn1 = recv(f1, fr1, sizeof(fr1) - 1u, MSG_DONTWAIT);
    CHECK(fn1 > 0 && strstr(fr1, "OK READY ") != NULL, "T9B recovered cleanly after BACKOFF expired");

    close(f1);
    close(f2);
    cam_prov_sock_server_close(&srv2);
    cam_prov_ctrl_destroy(&ctrl2);
    mock_env_destroy(&m2);
    mock_env_destroy(&m);
    cleanup_fake_assets(&a);
}

static uint64_t test_mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void test_t10_p0_p1_p2_hardening_and_real_os_noninstant_exit(const char *td)
{
    /* 10A (P0-1): Config override precedence + Fail-Closed on symlink/invalid override */
    {
        char def_p[192], ov_p[192], sym_p[192], bad_p[192];
        snprintf(def_p, sizeof(def_p), "%s/t10_def.conf", td);
        snprintf(ov_p, sizeof(ov_p), "%s/t10_ov.conf", td);
        snprintf(sym_p, sizeof(sym_p), "%s/t10_sym.conf", td);
        snprintf(bad_p, sizeof(bad_p), "%s/t10_bad.conf", td);
        write_file_mode(def_p, "enable=1\nidle_timeout_ms=12000\n", 0644);
        write_file_mode(ov_p, "enable=1\nidle_timeout_ms=45000\n", 0644);
        (void)symlink(ov_p, sym_p);
        write_file_mode(bad_p, "enable=1\nunknown_bad_key=1\n", 0644);

        struct cam_prov_config cfg;
        const char *used = NULL;
        CHECK(cam_prov_config_load_with_override("/nonexistent/cam_ov.conf", def_p, &cfg, &used) == 0 &&
              cfg.idle_timeout_ms == 12000u && used != NULL && strcmp(used, def_p) == 0,
              "T10A absent override falls back to default conf");
        CHECK(cam_prov_config_load_with_override(ov_p, def_p, &cfg, &used) == 0 &&
              cfg.idle_timeout_ms == 45000u && used != NULL && strcmp(used, ov_p) == 0,
              "T10A present override takes precedence over default conf");
        CHECK(cam_prov_config_load_with_override(sym_p, def_p, &cfg, &used) == -ELOOP &&
              used != NULL && strcmp(used, sym_p) == 0,
              "T10A symlink override fails closed (-ELOOP) without falling back");
        CHECK(cam_prov_config_load_with_override(bad_p, def_p, &cfg, &used) == -EINVAL &&
              used != NULL && strcmp(used, bad_p) == 0,
              "T10A malformed override fails closed (-EINVAL) without falling back");

        (void)unlink(def_p); (void)unlink(ov_p); (void)unlink(sym_p); (void)unlink(bad_p);
    }

    /* 10B (P0-2) + 10C (P1-3) + 10F (P2-1 critical vndsm & standalone aidlbgservice):
     * Verify ZERO LD_LIBRARY_PATH injection (never /system/lib64), max 1 probe per tick,
     * and critical death perception on enabled vndservicemanager and standalone aidlbgservice. */
    {
        struct fake_assets a;
        setup_fake_assets(&a, td, "t10m", false);
        struct cam_prov_config cfg;
        populate_cfg_from_assets(&cfg, &a, true); /* all 6 slots incl. standalone bg & pp */
        cfg.probe_interval_ms = 10u;
        cfg.backoff_base_ms = 400u;

        struct mock_env m;
        mock_env_init(&m);
        m.probe_ready_after = 2;
        struct cam_prov_sys_ops ops = make_mock_ops();
        struct cam_prov_ctrl ctrl;
        CHECK(cam_prov_ctrl_init(&ctrl, &cfg, &ops, &m) == 0, "T10B ctrl init");

        uint64_t lid = 0ULL;
        bool pending = false;
        struct cam_prov_snapshot snap;
        CHECK(cam_prov_ctrl_begin_acquire_nb(&ctrl, "t10_nb", false, &lid, &pending, &snap) == 0 && pending,
              "T10B begin_acquire_nb enters STARTING");

        /* P0-2: Assert EVERY spawned slot has ld_library_path == NULL (zero /system/lib64 leak) */
        bool any_ld_set = false;
        for (size_t i = 0; i < m.proc_cnt; i++) {
            if (m.procs[i].has_ld_library_path || strstr(m.procs[i].ld_library_path, "/system/lib64") != NULL) {
                any_ld_set = true;
            }
        }
        CHECK(m.proc_cnt == 6u && !any_ld_set,
              "T10B P0-2: all 6 slots spawned with ld_library_path==NULL (zero /system/lib64)");

        /* P1-3: Assert EVERY single cam_prov_ctrl_tick() executes at most 1 probe call! */
        bool exceeded_one_probe = false;
        int ticks_to_ready = 0;
        for (int step = 0; step < 10; step++) {
            m.clock_ms += 20ULL;
            int before = m.probe_calls;
            (void)cam_prov_ctrl_tick(&ctrl);
            int delta = m.probe_calls - before;
            if (delta > 1) exceeded_one_probe = true;
            ticks_to_ready++;
            cam_prov_ctrl_get_snapshot(&ctrl, &snap);
            if (snap.state == CAM_PROV_STATE_READY) break;
        }
        CHECK(!exceeded_one_probe && snap.state == CAM_PROV_STATE_READY && ticks_to_ready == 3,
              "T10C P1-3: each tick probes at most 1 unready service (3 ticks for prov+bg+pp)");

        /* P2-1: Crashing enabled vndservicemanager triggers immediate teardown + BACKOFF */
        pid_t vnd_pid = snap.slot_pids[CAM_SLOT_VNDSERVICEMANAGER];
        CHECK(vnd_pid > 1 && cam_prov_ctrl_on_child_reaped(&ctrl, vnd_pid, 0), "T10F crash vndsm");
        cam_prov_ctrl_get_snapshot(&ctrl, &snap);
        CHECK(snap.state == CAM_PROV_STATE_BACKOFF && snap.resident_procs == 0u,
              "T10F P2-1: enabled vndservicemanager death tears down stack into BACKOFF");

        /* Recover after backoff, then crash standalone aidlbgservice -> teardown + BACKOFF */
        m.clock_ms += 1000ULL;
        m.probe_calls = 0;
        m.probe_ready_after = 1;
        CHECK(cam_prov_ctrl_acquire(&ctrl, "t10_bg", &lid, &snap) == 0 && snap.state == CAM_PROV_STATE_READY,
              "T10F recover acquire before bg crash");
        pid_t bg_pid = snap.slot_pids[CAM_SLOT_AIDLBGSERVICE];
        CHECK(bg_pid > 1 && cam_prov_ctrl_on_child_reaped(&ctrl, bg_pid, 0), "T10F crash standalone aidlbgservice");
        cam_prov_ctrl_get_snapshot(&ctrl, &snap);
        CHECK(snap.state == CAM_PROV_STATE_BACKOFF && snap.resident_procs == 0u,
              "T10F P2-1: standalone aidlbgservice death tears down stack into BACKOFF");

        /* P1-4: Verify cam_prov_ctrl_acquire() detecting crash in READY returns -ECHILD & enters BACKOFF */
        m.clock_ms += 2000ULL;
        CHECK(cam_prov_ctrl_acquire(&ctrl, "t10_r1", &lid, &snap) == 0 && snap.state == CAM_PROV_STATE_READY,
              "T10F acquire before inline crash check");
        pid_t prov_pid = snap.slot_pids[CAM_SLOT_PROVIDER];
        for (size_t i = 0; i < m.proc_cnt; i++) {
            if (m.procs[i].pid == prov_pid) m.procs[i].alive = false;
        }
        CHECK(cam_prov_ctrl_acquire(&ctrl, "t10_r2", &lid, &snap) == -ECHILD &&
              snap.state == CAM_PROV_STATE_BACKOFF && snap.consec_failures == 1u,
              "T10F P1-4: acquire_ex detecting READY crash returns -ECHILD and enforces BACKOFF");

        cam_prov_ctrl_destroy(&ctrl);
        mock_env_destroy(&m);
        cleanup_fake_assets(&a);
    }

    /* 10D (P0-2 real exec + P1-4 real OS 20ms non-instant exit + P1-5 epoll + P2-1 waitid grandchild wipe) */
    {
        struct fake_assets a;
        setup_fake_assets(&a, td, "t10os", true);
        char env_dump[220], gc_pid_file[220], prov_gc_pid_file[220];
        snprintf(env_dump, sizeof(env_dump), "%s/prov_env.txt", a.root);
        snprintf(gc_pid_file, sizeof(gc_pid_file), "%s/sm_gc.pid", a.root);
        snprintf(prov_gc_pid_file, sizeof(prov_gc_pid_file), "%s/prov_gc.pid", a.root);

        /* Replace provider script: dump LD_LIBRARY_PATH, spawn its own grandchild, then sleep */
        char prov_sh[512];
        snprintf(prov_sh, sizeof(prov_sh),
                 "#!/bin/sh\n"
                 "printf 'LD=%%s\\n' \"${LD_LIBRARY_PATH:-UNSET}\" > '%s'\n"
                 "sleep 30 &\n"
                 "echo $! > '%s'\n"
                 "trap 'exit 0' TERM INT\n"
                 "sleep 30\n",
                 env_dump, prov_gc_pid_file);
        write_file_mode(a.provider, prov_sh, 0755);

        /* Replace sm script: spawn a grandchild (sleep 30 &) and delay 40ms on SIGTERM before exit */
        char sm_sh[512];
        snprintf(sm_sh, sizeof(sm_sh),
                 "#!/bin/sh\n"
                 "sleep 30 &\n"
                 "echo $! > '%s'\n"
                 "trap 'sleep 0.04; exit 0' TERM INT\n"
                 "while :; do sleep 0.05; done\n",
                 gc_pid_file);
        write_file_mode(a.sm, sm_sh, 0755);

        struct cam_prov_config cfg;
        populate_cfg_from_assets(&cfg, &a, false);
        cfg.isolate_mount_ns = false;
        cfg.vndservicemanager_bin[0] = '\0';
        cfg.allocator_bin[0] = '\0';
        cfg.require_bgservice_probe = false;
        cfg.probe_interval_ms = 10u;
        cfg.stop_grace_ms = 500u;
        cfg.backoff_base_ms = 300u;

        /* Pollute parent LD_LIBRARY_PATH to prove default_spawn_service strips it when req->ld_library_path==NULL */
        const char *old_ld = getenv("LD_LIBRARY_PATH");
        char saved_ld[256];
        bool had_old_ld = (old_ld != NULL);
        if (had_old_ld) snprintf(saved_ld, sizeof(saved_ld), "%s", old_ld);
        setenv("LD_LIBRARY_PATH", "/system/lib64:/system_ext/lib64", 1);

        struct cam_prov_sys_ops ops;
        cam_prov_default_sys_ops(&ops);
        ops.mount_binderfs = e2e_mock_mount;
        ops.umount_binderfs = e2e_mock_umount;
        ops.probe_aidl_service = e2e_mock_probe_ok;
        ops.log_line = mock_log_silent;

        struct cam_prov_ctrl ctrl;
        CHECK(cam_prov_ctrl_init(&ctrl, &cfg, &ops, NULL) == 0, "T10D real-OS ctrl init");

        int lfd = cam_prov_open_listen_socket(a.sock, false);
        CHECK(lfd >= 0, "T10D listen sock");
        struct cam_prov_sock_server srv;
        CHECK(cam_prov_sock_server_init(&srv, &ctrl, lfd, true, a.sock) == 0, "T10D srv init");
        int ep = epoll_create1(EPOLL_CLOEXEC);
        CHECK(ep >= 0 && cam_prov_sock_server_attach_epoll(&srv, ep) == 0, "T10D attach epoll");
        CHECK(cam_prov_ctrl_recommended_epoll_timeout_ms(&ctrl) == 100, "T10E IDLE epoll timeout == 100");

        struct sockaddr_un addr;
        memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", a.sock);

        /* P1-5: Client connect()+send() wakes epoll_wait IMMEDIATELY and single poll_once processes ACQUIRE */
        int c1 = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        CHECK(c1 >= 0 && connect(c1, (struct sockaddr *)&addr, sizeof(addr)) == 0, "T10E connect c1");
        uint64_t t0 = test_mono_ms();
        (void)send(c1, "ACQUIRE ep_fast", 15, MSG_NOSIGNAL);
        struct epoll_event evs[4];
        int en = epoll_wait(ep, evs, 4, 200);
        uint64_t dt = test_mono_ms() - t0;
        CHECK(en > 0 && cam_prov_sock_server_owns_fd(&srv, evs[0].data.fd) && dt < 50ULL,
              "T10E P1-5: epoll_wait woke immediately (<50ms) on cam_provider.v1 connect");
        (void)cam_prov_sock_server_poll_once(&srv, 0);
        char rbuf[256];
        memset(rbuf, 0, sizeof(rbuf));
        ssize_t rn = recv(c1, rbuf, sizeof(rbuf) - 1u, MSG_DONTWAIT);
        CHECK(rn > 0 && strstr(rbuf, "OK READY ") != NULL,
              "T10E P1-5: immediate recv on accept resolved ACQUIRE in single poll_once");
        CHECK(cam_prov_ctrl_recommended_epoll_timeout_ms(&ctrl) == 100, "T10E READY epoll timeout == 100");

        /* Wait briefly for child scripts to write env_dump, gc_pid_file, and prov_gc_pid_file */
        pid_t gc_pid = -1;
        pid_t prov_gc_pid = -1;
        for (int w = 0; w < 50; w++) {
            FILE *fp = fopen(gc_pid_file, "r");
            if (fp) {
                long v = 0;
                if (fscanf(fp, "%ld", &v) == 1 && v > 1) gc_pid = (pid_t)v;
                fclose(fp);
            }
            FILE *fp2 = fopen(prov_gc_pid_file, "r");
            if (fp2) {
                long v = 0;
                if (fscanf(fp2, "%ld", &v) == 1 && v > 1) prov_gc_pid = (pid_t)v;
                fclose(fp2);
            }
            if (gc_pid > 1 && prov_gc_pid > 1 && access(env_dump, R_OK) == 0) break;
            usleep(10000);
        }
        /* P0-2 real exec check: verify child did NOT inherit /system/lib64 in LD_LIBRARY_PATH */
        {
            char ebuf[128];
            memset(ebuf, 0, sizeof(ebuf));
            int efd = open(env_dump, O_RDONLY | O_CLOEXEC);
            if (efd >= 0) {
                ssize_t er = read(efd, ebuf, sizeof(ebuf) - 1u);
                if (er > 0) ebuf[(size_t)er] = '\0';
                close(efd);
            }
            CHECK(strstr(ebuf, "LD=UNSET") != NULL && strstr(ebuf, "/system/lib64") == NULL,
                  "T10B P0-2: real exec child did NOT receive /system/lib64 in LD_LIBRARY_PATH");
        }
        CHECK(gc_pid > 1 && kill(gc_pid, 0) == 0, "T10D sm grandchild sleep 30 is alive before teardown");
        CHECK(prov_gc_pid > 1 && kill(prov_gc_pid, 0) == 0, "T10D provider grandchild sleep 30 is alive before crash");

        /* Simulate real provider crash while sm takes 40ms to exit after SIGTERM! */
        struct cam_prov_snapshot snap;
        cam_prov_ctrl_get_snapshot(&ctrl, &snap);
        pid_t real_prov = snap.slot_pids[CAM_SLOT_PROVIDER];
        CHECK(real_prov > 1 && kill(real_prov, SIGKILL) == 0, "T10D SIGKILL real provider");
        usleep(20000); /* allow provider to become zombie */

        /* New client sends ACQUIRE -> begin_acquire_nb detects dead provider -> non-instant STOPPING! */
        int c2 = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        CHECK(c2 >= 0 && connect(c2, (struct sockaddr *)&addr, sizeof(addr)) == 0, "T10D connect c2");
        (void)send(c2, "ACQUIRE crash_hit", 17, MSG_NOSIGNAL);
        (void)cam_prov_sock_server_poll_once(&srv, 0);
        memset(rbuf, 0, sizeof(rbuf));
        rn = recv(c2, rbuf, sizeof(rbuf) - 1u, MSG_DONTWAIT);
        CHECK(rn > 0 && strstr(rbuf, "ERR -10 STOPPING") != NULL,
              "T10D P1-4: real-OS non-instant crash teardown returns deterministic ERR -10 STOPPING");
        cam_prov_ctrl_get_snapshot(&ctrl, &snap);
        CHECK(snap.state == CAM_PROV_STATE_STOPPING && cam_prov_ctrl_recommended_epoll_timeout_ms(&ctrl) <= 25,
              "T10E P1-5: non-instant STOPPING deterministically tightens epoll timeout <= 25ms");

        /* Drive ticks until non-instant 40ms sm finishes exiting -> BACKOFF + BOTH grandchildren killed! */
        bool reached_bo = false;
        for (int w = 0; w < 60; w++) {
            (void)cam_prov_sock_server_poll_once(&srv, 0);
            cam_prov_ctrl_get_snapshot(&ctrl, &snap);
            if (snap.state == CAM_PROV_STATE_BACKOFF && snap.resident_procs == 0u) {
                reached_bo = true;
                break;
            }
            usleep(10000);
        }
        CHECK(reached_bo && !snap.binderfs_mounted,
              "T10D P1-4: real-OS 40ms non-instant exit settled cleanly into BACKOFF resident=0");
        /* Verify BOTH sm grandchild AND crashed provider grandchild were wiped by waitid(WNOWAIT)+kill(-pid) */
        bool gc_gone = false;
        bool prov_gc_gone = false;
        for (int w = 0; w < 30; w++) {
            if (!gc_gone && kill(gc_pid, 0) != 0 && errno == ESRCH) gc_gone = true;
            if (!prov_gc_gone && kill(prov_gc_pid, 0) != 0 && errno == ESRCH) prov_gc_gone = true;
            if (gc_gone && prov_gc_gone) break;
            usleep(5000);
        }
        CHECK(gc_gone, "T10D P2-1: waitid(WNOWAIT)+kill(-pid,SIGKILL) wiped sm surviving grandchild (ESRCH)");
        CHECK(prov_gc_gone, "T10D P2-1: poll_any_critical_dead reap wiped crashed provider grandchild (ESRCH)");

        if (had_old_ld) setenv("LD_LIBRARY_PATH", saved_ld, 1);
        else unsetenv("LD_LIBRARY_PATH");

        close(c1);
        close(c2);
        cam_prov_sock_server_close(&srv);
        close(ep);
        cam_prov_ctrl_destroy(&ctrl);
        (void)unlink(env_dump);
        (void)unlink(gc_pid_file);
        (void)unlink(prov_gc_pid_file);
        cleanup_fake_assets(&a);
    }

    /* 10H (P1-4 real OS non-instant exit inside flush_pending_acquire_peers with 2 queued peers +
     *      P1-5 single-fd epoll batch isolation + P1-3 probe negative paths) */
    {
        struct fake_assets a;
        setup_fake_assets(&a, td, "t10fl", true);
        char gc_pid_file[220];
        snprintf(gc_pid_file, sizeof(gc_pid_file), "%s/sm_fl_gc.pid", a.root);
        char sm_sh[384];
        snprintf(sm_sh, sizeof(sm_sh),
                 "#!/bin/sh\n"
                 "sleep 30 &\n"
                 "echo $! > '%s'\n"
                 "trap 'sleep 0.04; exit 0' TERM INT\n"
                 "while :; do sleep 0.05; done\n",
                 gc_pid_file);
        write_file_mode(a.sm, sm_sh, 0755);

        struct cam_prov_config cfg;
        populate_cfg_from_assets(&cfg, &a, false);
        cfg.isolate_mount_ns = false;
        cfg.vndservicemanager_bin[0] = '\0';
        cfg.allocator_bin[0] = '\0';
        cfg.require_bgservice_probe = false;
        cfg.probe_interval_ms = 10u;
        cfg.stop_grace_ms = 500u;
        cfg.backoff_base_ms = 300u;

        /* Hold STARTING open until we SIGKILL provider so flush_pending_acquire_peers runs during STOPPING */
        struct mock_env m_hold;
        mock_env_init(&m_hold);
        m_hold.probe_always_fail = true;
        struct cam_prov_sys_ops ops;
        cam_prov_default_sys_ops(&ops);
        ops.mount_binderfs = e2e_mock_mount;
        ops.umount_binderfs = e2e_mock_umount;
        ops.probe_aidl_service = mock_probe_aidl;
        ops.log_line = mock_log_silent;

        struct cam_prov_ctrl ctrl;
        CHECK(cam_prov_ctrl_init(&ctrl, &cfg, &ops, &m_hold) == 0, "T10H ctrl init");
        int lfd = cam_prov_open_listen_socket(a.sock, false);
        CHECK(lfd >= 0, "T10H listen sock");
        struct cam_prov_sock_server srv;
        CHECK(cam_prov_sock_server_init(&srv, &ctrl, lfd, true, a.sock) == 0, "T10H srv init");
        int ep = epoll_create1(EPOLL_CLOEXEC);
        CHECK(ep >= 0 && cam_prov_sock_server_attach_epoll(&srv, ep) == 0, "T10H attach epoll");

        struct sockaddr_un addr;
        memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", a.sock);

        /* Verify single-fd handle_fd batch isolation with 2 peers before crash test */
        int e1 = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        int e2 = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        CHECK(e1 >= 0 && e2 >= 0 &&
              connect(e1, (struct sockaddr *)&addr, sizeof(addr)) == 0 &&
              connect(e2, (struct sockaddr *)&addr, sizeof(addr)) == 0, "T10H connect batch peers");
        struct epoll_event evs[8];
        int en = epoll_wait(ep, evs, 8, 200);
        for (int i = 0; i < en; i++) (void)cam_prov_sock_server_handle_fd(&srv, evs[i].data.fd);
        (void)send(e1, "STATUS", 6, MSG_NOSIGNAL);
        (void)send(e2, "STATUS", 6, MSG_NOSIGNAL);
        close(e1); /* e1 closes while e2 awaits reply in same epoll batch */
        en = epoll_wait(ep, evs, 8, 200);
        CHECK(en >= 2, "T10H both peer fds ready in same epoll batch");
        for (int i = 0; i < en; i++) {
            CHECK(cam_prov_sock_server_handle_fd(&srv, evs[i].data.fd),
                  "T10H handle_fd processed peer without invalidating sibling fd");
        }
        CHECK(!cam_prov_sock_server_handle_fd(&srv, 9999), "T10H unowned fd returns false");
        char sbuf[256];
        memset(sbuf, 0, sizeof(sbuf));
        ssize_t srn = recv(e2, sbuf, sizeof(sbuf) - 1u, MSG_DONTWAIT);
        CHECK(srn > 0 && strstr(sbuf, "OK STATE=IDLE") != NULL, "T10H sibling peer e2 got STATUS cleanly");
        close(e2);
        en = epoll_wait(ep, evs, 8, 200);
        for (int i = 0; i < en; i++) (void)cam_prov_sock_server_handle_fd(&srv, evs[i].data.fd);

        /* Now queue 2 peers in STARTING while sm spawns its grandchild */
        int q1 = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        int q2 = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        CHECK(q1 >= 0 && q2 >= 0 &&
              connect(q1, (struct sockaddr *)&addr, sizeof(addr)) == 0 &&
              connect(q2, (struct sockaddr *)&addr, sizeof(addr)) == 0, "T10H connect q1/q2");
        (void)send(q1, "ACQUIRE q1_fl", 13, MSG_NOSIGNAL);
        (void)send(q2, "ACQUIRE q2_fl", 13, MSG_NOSIGNAL);
        (void)cam_prov_sock_server_poll_once(&srv, 0);

        struct cam_prov_snapshot snap;
        cam_prov_ctrl_get_snapshot(&ctrl, &snap);
        CHECK(snap.state == CAM_PROV_STATE_STARTING && snap.slot_pids[CAM_SLOT_PROVIDER] > 1,
              "T10H entered STARTING with 2 queued peers");
        pid_t gc_pid = -1;
        for (int w = 0; w < 50; w++) {
            FILE *fp = fopen(gc_pid_file, "r");
            if (fp) {
                long v = 0;
                if (fscanf(fp, "%ld", &v) == 1 && v > 1) gc_pid = (pid_t)v;
                fclose(fp);
            }
            if (gc_pid > 1) break;
            usleep(10000);
        }
        CHECK(gc_pid > 1 && kill(gc_pid, 0) == 0, "T10H sm grandchild alive during STARTING");

        /* SIGKILL provider -> next tick transitions STARTING -> non-instant STOPPING (sm sleeps 40ms) ->
         * flush_pending_acquire_peers MUST deliver deterministic ERR -10 STOPPING to BOTH q1 & q2! */
        CHECK(kill(snap.slot_pids[CAM_SLOT_PROVIDER], SIGKILL) == 0, "T10H SIGKILL provider during STARTING");
        usleep(20000);
        (void)cam_prov_sock_server_poll_once(&srv, 0);

        char qr1[256], qr2[256];
        memset(qr1, 0, sizeof(qr1));
        memset(qr2, 0, sizeof(qr2));
        ssize_t qn1 = recv(q1, qr1, sizeof(qr1) - 1u, MSG_DONTWAIT);
        ssize_t qn2 = recv(q2, qr2, sizeof(qr2) - 1u, MSG_DONTWAIT);
        CHECK(qn1 > 0 && strstr(qr1, "ERR -10 STOPPING") != NULL &&
              qn2 > 0 && strstr(qr2, "ERR -10 STOPPING") != NULL,
              "T10H P1-4: flush_pending_acquire_peers delivered deterministic ERR -10 STOPPING to BOTH queued peers");

        bool reached_bo = false;
        for (int w = 0; w < 60; w++) {
            (void)cam_prov_sock_server_poll_once(&srv, 0);
            cam_prov_ctrl_get_snapshot(&ctrl, &snap);
            if (snap.state == CAM_PROV_STATE_BACKOFF && snap.resident_procs == 0u) {
                reached_bo = true;
                break;
            }
            usleep(10000);
        }
        CHECK(reached_bo && snap.consec_failures == 1u && !snap.binderfs_mounted,
              "T10H non-instant 40ms flush crash settled cleanly into BACKOFF");
        bool gc_gone = false;
        for (int w = 0; w < 30; w++) {
            if (kill(gc_pid, 0) != 0 && errno == ESRCH) { gc_gone = true; break; }
            usleep(5000);
        }
        CHECK(gc_gone, "T10H waitid(WNOWAIT)+kill(-pid,SIGKILL) wiped sm grandchild (ESRCH)");

        /* P1-3 negative probe paths (unsafe path, missing binder, non-binder regular file) */
        CHECK(cam_prov_probe_aidl_service_timeout("../bad", CAM_PROV_AIDL_PROVIDER_NAME, 25u) == -EINVAL,
              "T10H probe rejects unsafe binderfs path");
        CHECK(cam_prov_probe_aidl_service_timeout("/nonexistent/cam_binderfs", CAM_PROV_AIDL_PROVIDER_NAME, 25u) == -ENOENT,
              "T10H probe returns -ENOENT on missing binder dev");
        {
            char fake_bdir[200], fake_bdev[220];
            snprintf(fake_bdir, sizeof(fake_bdir), "%s/nonbinder", a.root);
            snprintf(fake_bdev, sizeof(fake_bdev), "%s/binder", fake_bdir);
            (void)mkdir(fake_bdir, 0755);
            write_file_mode(fake_bdev, "NOT_A_BINDER_DEV", 0644);
            CHECK(cam_prov_probe_aidl_service_timeout(fake_bdir, CAM_PROV_AIDL_PROVIDER_NAME, 25u) == -EAGAIN,
                  "T10H probe returns -EAGAIN on non-binder device (ioctl version fails)");
            (void)unlink(fake_bdev);
            (void)rmdir(fake_bdir);
        }

        close(q1);
        close(q2);
        cam_prov_sock_server_close(&srv);
        close(ep);
        cam_prov_ctrl_destroy(&ctrl);
        mock_env_destroy(&m_hold);
        (void)unlink(gc_pid_file);
        cleanup_fake_assets(&a);
    }

    /* 10G (P2-2): cam_prov_write_exec_secon Fail-Closed verification */
    {
        char attr_ok[192], attr_ro[192];
        snprintf(attr_ok, sizeof(attr_ok), "%s/attr_exec_ok", td);
        snprintf(attr_ro, sizeof(attr_ro), "%s/attr_exec_ro", td);
        write_file_mode(attr_ok, "", 0644);
        write_file_mode(attr_ro, "", 0444);

        CHECK(cam_prov_write_exec_secon(attr_ok, "u:r:dijun_sidecar_cam:s0") == 0,
              "T10G valid attr/exec write succeeds");
        CHECK(cam_prov_write_exec_secon("/nonexistent/attr/exec", "u:r:dijun_sidecar_cam:s0") == -ENOENT,
              "T10G missing attr/exec fails closed (-ENOENT)");
        if (geteuid() != 0u) {
            CHECK(cam_prov_write_exec_secon(attr_ro, "u:r:dijun_sidecar_cam:s0") < 0,
                  "T10G unwritable attr/exec fails closed");
        }
        CHECK(cam_prov_write_exec_secon(attr_ok, "") == -EINVAL,
              "T10G empty secon fails closed (-EINVAL)");

        (void)unlink(attr_ok);
        (void)chmod(attr_ro, 0644);
        (void)unlink(attr_ro);
    }
}

int main(int argc, char **argv)
{
    const char *base = (argc > 1 && argv[1][0]) ? argv[1] : ".";
    const char *bsp_root = (argc > 2 && argv[2][0]) ? argv[2] : "";
    char td[96];
    snprintf(td, sizeof(td), "%s/cs1_%ld", base, (long)getpid());
    (void)mkdir(td, 0755);

    int fd0 = count_open_fds();
    test_t1_config_parser(td, bsp_root);
    test_t2_preflight_fail_closed(td);
    test_t3_lifecycle_and_idle_reclaim(td);
    test_t4_singleflight_concurrency_tsan(td);
    test_t5_rollback_and_saturating_backoff(td);
    test_t6_real_fork_and_socket_e2e(td);
    test_t7_binder_wire_crash_leases_and_nb_socket_singleflight(td);
    test_t8_orphan_reclaim_detached_send_fail_and_cmd_validation(td);
    test_t9_stale_peer_lease_flush_recovery_dup_acq_backoff_and_framing(td);
    test_t10_p0_p1_p2_hardening_and_real_os_noninstant_exit(td);
    int fd1 = count_open_fds();
    int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : -1;
    (void)rmdir(td);

    CHECK(fd_delta == 0, "strict fd_delta == 0");
    printf("TEST_R8_R10_CAM_S1_PROVIDER_CTRL pass=%d fail=%d fd_delta=%d\n", g_pass, g_fail, fd_delta);
    return (g_fail == 0 && fd_delta == 0) ? 0 : 1;
}
