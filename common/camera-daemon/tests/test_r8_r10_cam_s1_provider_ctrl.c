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
#include <sys/prctl.h>
#include <sys/resource.h>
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
    memset(&ops, 0, sizeof(ops));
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
    CHECK(cfg.enable, "T1 Wave C4 default enable=1 (single-engine AIDL)");
    CHECK(cfg.backend_mode == CAM_PROV_MODE_AIDL_DUAL, "T1 default backend_mode=aidl_dual");
    CHECK(cfg.idle_peer_timeout_ms == CAM_PROV_DEFAULT_IDLE_PEER_TIMEOUT_MS,
          "T1 default idle_peer_timeout_ms == CAM_PROV_DEFAULT_IDLE_PEER_TIMEOUT_MS");
    CHECK(CAM_PROV_DEFAULT_START_TIMEOUT_MS == 12000u && cfg.start_timeout_ms == 12000u,
          "T1 default CAM_PROV_DEFAULT_START_TIMEOUT_MS == 12000u");

    if (bsp_root && bsp_root[0]) {
        char repo_conf[384];
        snprintf(repo_conf, sizeof(repo_conf), "%s/bsp/camera-daemon/configs/camera_provider.conf", bsp_root);
        CHECK(cam_prov_config_load_file(repo_conf, &cfg) == 0, "T1 load real repo camera_provider.conf");
        CHECK(cfg.enable && cfg.backend_mode == CAM_PROV_MODE_AIDL_DUAL,
              "T1 repo conf enables CAM-S1/S2 cutover (enable=1, backend_mode=aidl_dual)");
        CHECK(strcmp(cam_prov_backend_mode_name(cfg.backend_mode), "aidl_dual") == 0,
              "T1 backend_mode name == aidl_dual");
        CHECK(cfg.isolate_mount_ns, "T1 repo conf enables private mount-ns binderfs isolation");
        CHECK(cfg.idle_timeout_ms == 30000u, "T1 repo conf idle_timeout_ms=30000");
        CHECK(cfg.start_timeout_ms >= 10000u && cfg.start_timeout_ms == 12000u,
              "T1 repo conf start_timeout_ms==12000 (>=10000 for cold MIVI+ISP startup)");
        CHECK(cfg.require_gcb_probe && strcmp(cfg.gcb_bin, CAM_PROV_DEFAULT_GCB_BIN) == 0,
              "T1 repo conf wires VEU/GCB service binary and require_gcb_probe=1");

        /* b000030 D1-1A: verify init.dijun.sidecar.cfg grants CAP_KILL ("KILL") to dijun_sidecar_init */
        char sc_cfg_p[512];
        snprintf(sc_cfg_p, sizeof(sc_cfg_p), "%s/bsp/perf-standby/configs/00c/init.dijun.sidecar.cfg", bsp_root);
        int scfd = open(sc_cfg_p, O_RDONLY | O_CLOEXEC);
        CHECK(scfd >= 0, "T1 open real repo init.dijun.sidecar.cfg");
        if (scfd >= 0) {
            char scbuf[32768];
            size_t tot = 0u;
            while (tot + 1u < sizeof(scbuf)) {
                ssize_t nr = read(scfd, scbuf + tot, sizeof(scbuf) - 1u - tot);
                if (nr <= 0) break;
                tot += (size_t)nr;
            }
            close(scfd);
            scbuf[tot] = '\0';
            const char *svc = strstr(scbuf, "\"name\": \"dijun_sidecar_init\"");
            const char *caps = svc ? strstr(svc, "\"caps\": [") : NULL;
            const char *caps_end = caps ? strchr(caps, ']') : NULL;
            bool has_kill_cap = false;
            if (caps && caps_end && caps_end > caps) {
                const char *kp = strstr(caps, "\"KILL\"");
                if (kp && kp < caps_end) has_kill_cap = true;
            }
            CHECK(has_kill_cap, "T1 init.dijun.sidecar.cfg dijun_sidecar_init caps includes \"KILL\"");
        }
    }

    char c_ok[192], c_sym[192], c_badk[192], c_trav[192], c_nul[192], c_legm[192], c_legk[192];
    snprintf(c_ok, sizeof(c_ok), "%s/ok.conf", td);
    snprintf(c_sym, sizeof(c_sym), "%s/sym.conf", td);
    snprintf(c_badk, sizeof(c_badk), "%s/badk.conf", td);
    snprintf(c_trav, sizeof(c_trav), "%s/trav.conf", td);
    snprintf(c_nul, sizeof(c_nul), "%s/nul.conf", td);
    snprintf(c_legm, sizeof(c_legm), "%s/legm.conf", td);
    snprintf(c_legk, sizeof(c_legk), "%s/legk.conf", td);

    write_file_mode(c_ok, "enable=1\nbackend_mode=aidl_dual\nisolate_mount_ns=0\nidle_timeout_ms=15000\nidle_peer_timeout_ms=25000\n", 0644);
    (void)symlink(c_ok, c_sym);
    write_file_mode(c_badk, "enable=1\nunknown_knob=99\n", 0644);
    write_file_mode(c_trav, "enable=1\nprovider_bin=/vendor/../etc/passwd\n", 0644);
    write_file_mode(c_legm, "enable=1\nbackend_mode=legacy_rci\n", 0644);
    write_file_mode(c_legk, "enable=1\nlegacy_os4_bridge_keep=1\n", 0644);

    int nfd = open(c_nul, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (nfd >= 0) {
        const char raw[] = "enable=1\0hidden=1\n";
        (void)write(nfd, raw, sizeof(raw) - 1u);
        close(nfd);
    }

    CHECK(cam_prov_config_load_file(c_ok, &cfg) == 0 && cfg.enable && !cfg.isolate_mount_ns &&
          cfg.idle_timeout_ms == 15000u && cfg.idle_peer_timeout_ms == 25000u, "T1 valid conf loads");
    CHECK(cam_prov_config_load_file(c_sym, &cfg) < 0, "T1 symlink conf rejected");
    CHECK(cam_prov_config_load_file(c_badk, &cfg) < 0, "T1 unknown key rejected Fail-Closed");
    CHECK(cam_prov_config_load_file(c_legm, &cfg) == -EINVAL, "T1 Wave C4 legacy_rci mode rejected Fail-Closed");
    CHECK(cam_prov_config_load_file(c_legk, &cfg) == -EINVAL, "T1 Wave C4 legacy_os4_bridge_keep rejected Fail-Closed");
    CHECK(cam_prov_config_load_file(c_trav, &cfg) < 0, "T1 path traversal rejected");
    CHECK(cam_prov_config_load_file(c_nul, &cfg) < 0, "T1 embedded NUL rejected");
    CHECK(!cam_prov_path_is_safe("../escape"), "T1 relative path unsafe");
    CHECK(!cam_prov_path_is_safe("/a/../b"), "T1 dotdot path unsafe");

    (void)unlink(c_ok); (void)unlink(c_sym); (void)unlink(c_badk); (void)unlink(c_trav);
    (void)unlink(c_nul); (void)unlink(c_legm); (void)unlink(c_legk);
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

    /* 8A: All waiting clients disconnect during non-blocking STARTING -> P0-2 / A10 0_resident:
     * last awaiting peer disconnect MUST immediately abort STARTING and reclaim to IDLE
     * (resident=0, binderfs=0), NEVER finish booting XrCamProvider into a 30s DRAINING window! */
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

    /* Disconnect FIRST waiter -> second waiter still awaiting, MUST stay STARTING */
    close(cb);
    (void)cam_prov_sock_server_poll_once(&srv, 0);
    cam_prov_ctrl_get_snapshot(&ctrl, &snap);
    CHECK(snap.state == CAM_PROV_STATE_STARTING && snap.active_leases == 0u,
          "T8A stays STARTING while 1 awaiting peer remains");

    /* Disconnect LAST waiter -> MUST immediately abort STARTING -> IDLE resident=0 binderfs=0 */
    close(cd);
    (void)cam_prov_sock_server_poll_once(&srv, 0);
    m.clock_ms += 20ULL;
    (void)cam_prov_sock_server_poll_once(&srv, 0);
    cam_prov_ctrl_get_snapshot(&ctrl, &snap);
    CHECK(snap.state == CAM_PROV_STATE_IDLE && snap.resident_procs == 0u &&
          !snap.binderfs_mounted && snap.active_leases == 0u &&
          snap.start_count == 0ULL && ctrl.next_lease_id == 0ULL && snap.reclaim_count == 1ULL,
          "T8A last awaiting peer disconnect immediately aborted STARTING -> IDLE resident=0 binderfs=0");

    /* 8A-2: RECLAIM FORCE during STARTING with live awaiting peer immediately aborts STARTING,
     * flushes awaiting peer with ERR -125 (-ECANCELED), and reclaims to IDLE resident=0 binderfs=0 */
    {
        m.probe_ready_after = 6;
        m.probe_calls = 0;
        int cw = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        int cf = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        CHECK(cw >= 0 && cf >= 0, "T8A2 sockets");
        CHECK(connect(cw, (struct sockaddr *)&addr, sizeof(addr)) == 0 &&
              connect(cf, (struct sockaddr *)&addr, sizeof(addr)) == 0, "T8A2 connect");
        (void)send(cw, "ACQUIRE force_waiter", 20, MSG_NOSIGNAL);
        (void)cam_prov_sock_server_poll_once(&srv, 0);
        cam_prov_ctrl_get_snapshot(&ctrl, &snap);
        CHECK(snap.state == CAM_PROV_STATE_STARTING && snap.resident_procs > 0u && snap.binderfs_mounted,
              "T8A2 entered STARTING with resident procs and binderfs mounted");
        (void)send(cf, "RECLAIM FORCE", 13, MSG_NOSIGNAL);
        (void)cam_prov_sock_server_poll_once(&srv, 0);
        (void)cam_prov_sock_server_poll_once(&srv, 0);
        char fresp[160] = {0}, wresp[160] = {0};
        ssize_t fn = recv(cf, fresp, sizeof(fresp) - 1u, MSG_DONTWAIT);
        ssize_t wn = recv(cw, wresp, sizeof(wresp) - 1u, MSG_DONTWAIT);
        cam_prov_ctrl_get_snapshot(&ctrl, &snap);
        CHECK(fn > 0 && strstr(fresp, "OK IDLE resident=0") != NULL,
              "T8A2 RECLAIM FORCE replied OK IDLE resident=0 immediately");
        CHECK(wn > 0 && strstr(wresp, "ERR -125") != NULL,
              "T8A2 awaiting peer received ERR -125 (-ECANCELED) on RECLAIM FORCE");
        CHECK(snap.state == CAM_PROV_STATE_IDLE && snap.resident_procs == 0u &&
              !snap.binderfs_mounted && snap.active_leases == 0u,
              "T8A2 controller reclaimed cleanly to IDLE resident=0 binderfs=0");
        close(cw);
        close(cf);
        (void)cam_prov_sock_server_poll_once(&srv, 0);
    }

    /* 8B-1: ACQUIRE_DETACHED send() failure in handle_peer_command (instant READY)
     * MUST immediately release detached lease (ZERO leak -> enters DRAINING -> IDLE)! */
    m.probe_ready_after = 1;
    m.probe_calls = 0;
    uint64_t lid_before_8b1 = ctrl.next_lease_id;
    uint64_t rec_before_8b1 = snap.reclaim_count;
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
    CHECK(snap.state == CAM_PROV_STATE_IDLE && snap.resident_procs == 0u && snap.reclaim_count == rec_before_8b1 + 1ULL,
          "T8B1 stack reclaimed after immediate detached send failure");

    /* 8B-2: ACQUIRE_DETACHED send() failure in flush_pending_acquire_peers (async STARTING->READY)
     * MUST immediately release detached lease (ZERO leak -> enters DRAINING -> IDLE)! */
    m.probe_ready_after = 3;
    m.probe_calls = 0;
    uint64_t lid_before_8b2 = ctrl.next_lease_id;
    uint64_t rec_before_8b2 = snap.reclaim_count;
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
    CHECK(snap.state == CAM_PROV_STATE_IDLE && snap.resident_procs == 0u && snap.reclaim_count == rec_before_8b2 + 1ULL,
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

struct t11_log_capture {
    pthread_mutex_t mu;
    char buf[8192];
    size_t len;
    char vnd_bin[256];
    char vnd_arg1[128];
    int vnd_spawns;
};

static void t11_log_fn(const char *msg, void *ctx)
{
    struct t11_log_capture *lc = (struct t11_log_capture *)ctx;
    if (!lc || !msg) return;
    pthread_mutex_lock(&lc->mu);
    size_t mlen = strlen(msg);
    if (lc->len + mlen + 2u < sizeof(lc->buf)) {
        memcpy(lc->buf + lc->len, msg, mlen);
        lc->len += mlen;
        lc->buf[lc->len++] = '\n';
        lc->buf[lc->len] = '\0';
    }
    pthread_mutex_unlock(&lc->mu);
}

static int t11_mount_noop(const char *dir, uint32_t *maj, void *ctx)
{
    (void)ctx;
    (void)mkdir(dir, 0755);
    if (maj) *maj = 511u;
    return 0;
}

static int t11_umount_noop(const char *dir, void *ctx)
{
    (void)ctx;
    (void)rmdir(dir);
    return 0;
}

static int t11_probe_pending(const char *dir, const char *name, void *ctx)
{
    (void)dir;
    (void)name;
    (void)ctx;
    return -EAGAIN;
}

static pid_t t11_spawn_real_and_record(const struct cam_prov_spawn_req *req, void *ctx)
{
    struct t11_log_capture *lc = (struct t11_log_capture *)ctx;
    if (lc && req && req->slot == CAM_SLOT_VNDSERVICEMANAGER) {
        pthread_mutex_lock(&lc->mu);
        lc->vnd_spawns++;
        snprintf(lc->vnd_bin, sizeof(lc->vnd_bin), "%s", req->bin_path ? req->bin_path : "");
        snprintf(lc->vnd_arg1, sizeof(lc->vnd_arg1), "%s", req->arg1 ? req->arg1 : "");
        pthread_mutex_unlock(&lc->mu);
    }
    pid_t pid = fork();
    if (pid < 0) return -errno;
    if (pid == 0) {
        (void)setpgid(0, 0);
        char *argv_exec[3];
        argv_exec[0] = (char *)req->bin_path;
        argv_exec[1] = (char *)req->arg1;
        argv_exec[2] = NULL;
        execv(req->bin_path, argv_exec);
        _exit(127);
    }
    (void)setpgid(pid, pid);
    return pid;
}

static void test_t11_b000028_exit_code_logging_and_vndsm_symlink(const char *td)
{
    /* 11A: Real OS child exiting with exit_code=42 + vndservicemanager symlink -> servicemanager /dev/vndbinder */
    {
        struct fake_assets a;
        setup_fake_assets(&a, td, "t11a", true);
        write_file_mode(a.provider, "#!/bin/sh\nexit 42\n", 0755);
        /* Replace regular vndservicemanager with symlink -> servicemanager (mimicking sidecar shim) */
        (void)unlink(a.vndsm);
        CHECK(symlink(a.sm, a.vndsm) == 0, "T11A symlink vndsm -> sm");

        struct cam_prov_config cfg;
        populate_cfg_from_assets(&cfg, &a, false);
        cfg.isolate_mount_ns = true;
        cfg.start_timeout_ms = 600u;
        cfg.probe_interval_ms = 10u;

        struct t11_log_capture lc;
        memset(&lc, 0, sizeof(lc));
        pthread_mutex_init(&lc.mu, NULL);

        struct cam_prov_sys_ops ops;
        cam_prov_default_sys_ops(&ops);
        ops.mount_binderfs = t11_mount_noop;
        ops.umount_binderfs = t11_umount_noop;
        ops.spawn_service = t11_spawn_real_and_record;
        ops.probe_aidl_service = t11_probe_pending;
        ops.log_line = t11_log_fn;

        struct cam_prov_ctrl ctrl;
        CHECK(cam_prov_ctrl_init(&ctrl, &cfg, &ops, &lc) == 0, "T11A init");
        uint64_t lid = 0ULL;
        struct cam_prov_snapshot snap;
        int rc = cam_prov_ctrl_acquire(&ctrl, "t11a", &lid, &snap);
        CHECK(rc == -ECHILD && lid == 0ULL && snap.resident_procs == 0u,
              "T11A premature exit_code=42 aborted cleanly with -ECHILD");
        pthread_mutex_lock(&lc.mu);
        CHECK(strstr(lc.buf, "WIFEXITED=1 WIFSIGNALED=0 exit_code=42") != NULL,
              "T11A reap log captures exact WIFEXITED=1 exit_code=42");
        CHECK(strstr(lc.buf, "exited prematurely (pid=") != NULL,
              "T11A abort log includes exact pid & exit status");
        CHECK(lc.vnd_spawns == 1 && strcmp(lc.vnd_bin, a.sm) == 0 &&
              strcmp(lc.vnd_arg1, "/dev/vndbinder") == 0,
              "T11A symlink vndsm falls back to servicemanager with arg1=/dev/vndbinder");
        pthread_mutex_unlock(&lc.mu);

        cam_prov_ctrl_destroy(&ctrl);
        pthread_mutex_destroy(&lc.mu);
        cleanup_fake_assets(&a);
    }

    /* 11B: Real OS child killed by signal (SIGABRT=6) -> WIFSIGNALED=1 term_sig=6 logged */
    {
        struct fake_assets a;
        setup_fake_assets(&a, td, "t11b", true);
        write_file_mode(a.provider, "#!/bin/sh\nkill -6 $$\nsleep 1\n", 0755);

        struct cam_prov_config cfg;
        populate_cfg_from_assets(&cfg, &a, false);
        cfg.vndservicemanager_bin[0] = '\0';
        cfg.allocator_bin[0] = '\0';
        cfg.start_timeout_ms = 600u;
        cfg.probe_interval_ms = 10u;

        struct t11_log_capture lc;
        memset(&lc, 0, sizeof(lc));
        pthread_mutex_init(&lc.mu, NULL);

        struct cam_prov_sys_ops ops;
        cam_prov_default_sys_ops(&ops);
        ops.mount_binderfs = t11_mount_noop;
        ops.umount_binderfs = t11_umount_noop;
        ops.spawn_service = t11_spawn_real_and_record;
        ops.probe_aidl_service = t11_probe_pending;
        ops.log_line = t11_log_fn;

        struct cam_prov_ctrl ctrl;
        CHECK(cam_prov_ctrl_init(&ctrl, &cfg, &ops, &lc) == 0, "T11B init");
        uint64_t lid = 0ULL;
        struct cam_prov_snapshot snap;
        int rc = cam_prov_ctrl_acquire(&ctrl, "t11b", &lid, &snap);
        CHECK(rc == -ECHILD && lid == 0ULL && snap.resident_procs == 0u,
              "T11B premature SIGABRT aborted cleanly with -ECHILD");
        pthread_mutex_lock(&lc.mu);
        CHECK(strstr(lc.buf, "WIFEXITED=0 WIFSIGNALED=1 term_sig=6") != NULL,
              "T11B reap log captures exact WIFSIGNALED=1 term_sig=6");
        pthread_mutex_unlock(&lc.mu);

        cam_prov_ctrl_destroy(&ctrl);
        pthread_mutex_destroy(&lc.mu);
        cleanup_fake_assets(&a);
    }
}

/* ==================== T12 (b000030 D1): -EPERM Fail-Closed & cam_provider cgroup.procs ==================== */

struct t12_eperm_ctx {
    struct mock_env base;
    int inject_sig_err;
    bool ignore_sigkill;
    char cg_file[256];
    pid_t cg_escaped_pid;
    bool cg_escaped_alive;
    int cg_sigkill_calls;
    char logs[8192];
    size_t log_len;
};

static uint64_t t12_now_ms(void *ctx) { return mock_now_ms(&((struct t12_eperm_ctx *)ctx)->base); }
static void t12_sleep_ms(uint32_t ms, void *ctx) { mock_sleep_ms(ms, &((struct t12_eperm_ctx *)ctx)->base); }
static int t12_mount(const char *d, uint32_t *m, void *ctx) { return mock_mount_binderfs(d, m, &((struct t12_eperm_ctx *)ctx)->base); }
static int t12_umount(const char *d, void *ctx) { return mock_umount_binderfs(d, &((struct t12_eperm_ctx *)ctx)->base); }
static pid_t t12_spawn(const struct cam_prov_spawn_req *r, void *ctx) { return mock_spawn_service(r, &((struct t12_eperm_ctx *)ctx)->base); }
static int t12_probe(const char *d, const char *n, void *ctx) { return mock_probe_aidl(d, n, &((struct t12_eperm_ctx *)ctx)->base); }
static pid_t t12_waitpid(pid_t p, int *st, void *ctx) { return mock_waitpid_nb(p, st, &((struct t12_eperm_ctx *)ctx)->base); }

static void t12_log(const char *msg, void *ctx)
{
    struct t12_eperm_ctx *t = (struct t12_eperm_ctx *)ctx;
    if (!t || !msg) return;
    pthread_mutex_lock(&t->base.mu);
    size_t mlen = strlen(msg);
    if (t->log_len + mlen + 2u < sizeof(t->logs)) {
        memcpy(t->logs + t->log_len, msg, mlen);
        t->log_len += mlen;
        t->logs[t->log_len++] = '\n';
        t->logs[t->log_len] = '\0';
    }
    pthread_mutex_unlock(&t->base.mu);
}

static int t12_send_signal(pid_t pid, int sig, void *ctx)
{
    struct t12_eperm_ctx *t = (struct t12_eperm_ctx *)ctx;
    pthread_mutex_lock(&t->base.mu);
    int inj = t->inject_sig_err;
    bool ign_kill = t->ignore_sigkill;
    if (sig == SIGTERM) t->base.sigterm_calls++;
    if (sig == SIGKILL) t->base.sigkill_calls++;
    if (pid == t->cg_escaped_pid) {
        if (sig == SIGKILL) t->cg_sigkill_calls++;
        if (inj != 0) {
            pthread_mutex_unlock(&t->base.mu);
            return inj;
        }
        if (!t->cg_escaped_alive) {
            pthread_mutex_unlock(&t->base.mu);
            return -ESRCH;
        }
        if (sig == SIGKILL && !ign_kill) {
            t->cg_escaped_alive = false;
            if (t->cg_file[0] != '\0') {
                write_file_mode(t->cg_file, "", 0644);
            }
        }
        pthread_mutex_unlock(&t->base.mu);
        return 0;
    }
    if (inj != 0) {
        pthread_mutex_unlock(&t->base.mu);
        return inj;
    }
    if (ign_kill) {
        pthread_mutex_unlock(&t->base.mu);
        return 0;
    }
    pthread_mutex_unlock(&t->base.mu);
    return mock_send_signal(pid, sig, &t->base);
}

static struct cam_prov_sys_ops make_t12_ops(void)
{
    struct cam_prov_sys_ops ops;
    memset(&ops, 0, sizeof(ops));
    ops.now_ms = t12_now_ms;
    ops.sleep_ms = t12_sleep_ms;
    ops.mount_binderfs = t12_mount;
    ops.umount_binderfs = t12_umount;
    ops.spawn_service = t12_spawn;
    ops.probe_aidl_service = t12_probe;
    ops.send_signal = t12_send_signal;
    ops.waitpid_nb = t12_waitpid;
    ops.log_line = t12_log;
    return ops;
}

struct t12g_follower_arg {
    struct cam_prov_ctrl *ctrl;
    int done;
    int rc;
    uint64_t lid;
};

static void *t12g_follower_thread_fn(void *vp)
{
    struct t12g_follower_arg *a = (struct t12g_follower_arg *)vp;
    struct cam_prov_snapshot snap;
    a->rc = cam_prov_ctrl_acquire_ex(a->ctrl, "t12g_follower", false, &a->lid, &snap);
    __atomic_store_n(&a->done, 1, __ATOMIC_RELEASE);
    return NULL;
}

static char g_pdeath_mark_path[256];
static void pdeath_child_sigterm_handler(int sig)
{
    (void)sig;
    if (g_pdeath_mark_path[0]) {
        int fd = open(g_pdeath_mark_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (fd >= 0) {
            ssize_t w = write(fd, "GOT_SIGTERM\n", 12);
            (void)w;
            close(fd);
        }
    }
    _exit(0);
}

static int maybe_run_pdeathsig_child_mode(int argc, char **argv)
{
    if (argc < 2 || strncmp(argv[1], "--pdeathsig-child=", 18) != 0) return -1;
    char spec[800];
    snprintf(spec, sizeof(spec), "%s", argv[1] + 18);
    char *s1 = strchr(spec, '|');
    if (!s1) _exit(2);
    *s1++ = '\0';
    char *s2 = strchr(s1, '|');
    if (!s2) _exit(2);
    *s2++ = '\0';
    snprintf(g_pdeath_mark_path, sizeof(g_pdeath_mark_path), "%s", s2);

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = pdeath_child_sigterm_handler;
    sigemptyset(&sa.sa_mask);
    (void)sigaction(SIGTERM, &sa, NULL);

    int pdsig = 0;
    (void)prctl(PR_GET_PDEATHSIG, &pdsig, 0, 0, 0);
    char buf[32];
    snprintf(buf, sizeof(buf), "%d\n", pdsig);
    write_file_mode(s1, buf, 0644);
    snprintf(buf, sizeof(buf), "%d\n", (int)getpid());
    write_file_mode(spec, buf, 0644);

    for (;;) pause();
    _exit(0);
}

static void test_t12_b000030_d1_eperm_failclosed_and_cgroup_sweep(const char *td)
{
    /* 12A: -EPERM on send_signal MUST NOT clear slot_pids[], MUST NOT fake resident=0,
     * MUST increment reclaim_signal_err_count, keep STOPPING, reject new ACQUIRE with -EAGAIN,
     * and recover cleanly once CAP_KILL (-EPERM) is resolved. */
    {
        struct fake_assets a;
        setup_fake_assets(&a, td, "t12a", false);
        struct cam_prov_config cfg;
        populate_cfg_from_assets(&cfg, &a, false);
        cfg.stop_grace_ms = 200u;

        struct t12_eperm_ctx tc;
        memset(&tc, 0, sizeof(tc));
        mock_env_init(&tc.base);
        struct cam_prov_sys_ops ops = make_t12_ops();

        struct cam_prov_ctrl ctrl;
        CHECK(cam_prov_ctrl_init(&ctrl, &cfg, &ops, &tc) == 0, "T12A init");
        cam_prov_ctrl_set_cgroup_procs_path(&ctrl, NULL);

        uint64_t lid = 0ULL;
        struct cam_prov_snapshot snap;
        CHECK(cam_prov_ctrl_acquire(&ctrl, "t12a_cli", &lid, &snap) == 0 && snap.resident_procs == 4u,
              "T12A acquired with 4 resident slots");
        CHECK(cam_prov_ctrl_release(&ctrl, lid) == 0, "T12A release lease");

        /* Inject -EPERM (missing CAP_KILL) and trigger non-blocking reclaim */
        tc.inject_sig_err = -EPERM;
        CHECK(cam_prov_ctrl_begin_reclaim_nb(&ctrl, false) == 0, "T12A begin reclaim");
        for (int step = 0; step < 6; step++) {
            tc.base.clock_ms += 600ULL;
            (void)cam_prov_ctrl_tick(&ctrl);
        }
        cam_prov_ctrl_get_snapshot(&ctrl, &snap);
        CHECK(snap.state == CAM_PROV_STATE_STOPPING, "T12A stays STOPPING under -EPERM (never fakes IDLE)");
        CHECK(snap.resident_procs == 4u, "T12A preserves all 4 live slot_pids[] (NEVER force-cleared)");
        CHECK(snap.binderfs_mounted, "T12A binderfs remains mounted while orphans alive");
        CHECK(snap.reclaim_count == 0ULL, "T12A reclaim_count stays 0 while orphans alive");
        CHECK(snap.reclaim_signal_err_count >= 12ULL, "T12A reclaim_signal_err_count incremented on -EPERM");
        CHECK(strstr(tc.logs, "ERROR ") != NULL && strstr(tc.logs, "reclaim_stuck") != NULL,
              "T12A logged ERROR + reclaim_stuck warning");
        CHECK(strstr(tc.logs, "resident=0") == NULL,
              "T12A NEVER logged false resident=0");
        CHECK(strstr(tc.logs, "next_retry_ms=2000") != NULL &&
              strstr(tc.logs, "next_retry_ms=10000") != NULL,
              "T12A exponential backoff progressed 500ms -> 2s -> 10s");

        /* Attempt ACQUIRE while stuck in STOPPING -> MUST reject with -EAGAIN (zero new orphans!) */
        int spawns_before = tc.base.spawn_calls;
        uint64_t lid2 = 0ULL;
        bool pending2 = false;
        CHECK(cam_prov_ctrl_begin_acquire_nb(&ctrl, "t12a_second", false, &lid2, &pending2, &snap) == -EAGAIN &&
              !pending2 && tc.base.spawn_calls == spawns_before,
              "T12A rejects ACQUIRE during stuck STOPPING with -EAGAIN (0 new orphans)");

        /* Sync reclaim_now MUST return -EPERM boundedly without hanging */
        CHECK(cam_prov_ctrl_reclaim_now(&ctrl, true) == -EPERM,
              "T12A sync reclaim_now returns -EPERM boundedly without deadlock");
        cam_prov_ctrl_get_snapshot(&ctrl, &snap);
        CHECK(snap.state == CAM_PROV_STATE_STOPPING && snap.resident_procs == 4u,
              "T12A still STOPPING with 4 intact slots after bounded sync reclaim");

        /* Restore CAP_KILL (clear -EPERM) and advance past 10s backoff -> next retry SIGKILL cleans stack */
        tc.inject_sig_err = 0;
        tc.base.clock_ms += 10000ULL;
        CHECK(cam_prov_ctrl_tick(&ctrl) == 2, "T12A tick completes reclaim once -EPERM clears and backoff elapses");
        cam_prov_ctrl_get_snapshot(&ctrl, &snap);
        CHECK(snap.state == CAM_PROV_STATE_IDLE && snap.resident_procs == 0u &&
              !snap.binderfs_mounted && snap.reclaim_count == 1ULL,
              "T12A cleanly reached IDLE resident=0 after real SIGKILL");

        cam_prov_ctrl_destroy(&ctrl);
        mock_env_destroy(&tc.base);
        cleanup_fake_assets(&a);
    }

    /* 12B: Explicit mock opt-in flag (force_clear_unreapable_slots) works ONLY when opted-in */
    {
        struct fake_assets a;
        setup_fake_assets(&a, td, "t12b", false);
        struct cam_prov_config cfg;
        populate_cfg_from_assets(&cfg, &a, false);
        cfg.stop_grace_ms = 100u;

        struct t12_eperm_ctx tc;
        memset(&tc, 0, sizeof(tc));
        mock_env_init(&tc.base);
        struct cam_prov_sys_ops ops = make_t12_ops();

        struct cam_prov_ctrl ctrl;
        CHECK(cam_prov_ctrl_init(&ctrl, &cfg, &ops, &tc) == 0, "T12B init");
        cam_prov_ctrl_set_cgroup_procs_path(&ctrl, NULL);
        uint64_t lid = 0ULL;
        CHECK(cam_prov_ctrl_acquire(&ctrl, "t12b_cli", &lid, NULL) == 0, "T12B acquire");
        CHECK(cam_prov_ctrl_release(&ctrl, lid) == 0, "T12B release");

        tc.ignore_sigkill = true;
        CHECK(cam_prov_ctrl_begin_reclaim_nb(&ctrl, false) == 0, "T12B begin reclaim");
        tc.base.clock_ms += 150ULL;
        (void)cam_prov_ctrl_tick(&ctrl); /* sends SIGKILL */
        tc.base.clock_ms += 600ULL;
        (void)cam_prov_ctrl_tick(&ctrl); /* default force_clear=false -> stays STOPPING */
        struct cam_prov_snapshot snap;
        cam_prov_ctrl_get_snapshot(&ctrl, &snap);
        CHECK(snap.state == CAM_PROV_STATE_STOPPING && snap.resident_procs == 4u,
              "T12B default force_clear_unreapable_slots=false keeps STOPPING on unkillable mock");

        /* Opt in explicitly for mock-only force clear (advance past 2s backoff) */
        ctrl.force_clear_unreapable_slots = true;
        tc.base.clock_ms += 2050ULL;
        CHECK(cam_prov_ctrl_tick(&ctrl) == 2, "T12B explicit mock opt-in clears past deadline");
        cam_prov_ctrl_get_snapshot(&ctrl, &snap);
        CHECK(snap.state == CAM_PROV_STATE_IDLE && snap.resident_procs == 0u,
              "T12B mock opt-in completed cleanly");

        cam_prov_ctrl_destroy(&ctrl);
        mock_env_destroy(&tc.base);
        cleanup_fake_assets(&a);
    }

    /* 12C: cam_provider/cgroup.procs secondary verification & SIGKILL (mock + real OS grandchild) */
    {
        struct fake_assets a;
        setup_fake_assets(&a, td, "t12c", false);
        struct cam_prov_config cfg;
        populate_cfg_from_assets(&cfg, &a, false);
        cfg.stop_grace_ms = 120u;

        char cg_p[256];
        snprintf(cg_p, sizeof(cg_p), "%s/cam_provider_cgroup.procs", a.root);
        write_file_mode(cg_p, "55555\n", 0644);

        struct t12_eperm_ctx tc;
        memset(&tc, 0, sizeof(tc));
        mock_env_init(&tc.base);
        snprintf(tc.cg_file, sizeof(tc.cg_file), "%s", cg_p);
        tc.cg_escaped_pid = 55555;
        tc.cg_escaped_alive = true;
        struct cam_prov_sys_ops ops = make_t12_ops();

        struct cam_prov_ctrl ctrl;
        CHECK(cam_prov_ctrl_init(&ctrl, &cfg, &ops, &tc) == 0, "T12C init");
        cam_prov_ctrl_set_cgroup_procs_path(&ctrl, cg_p);

        uint64_t lid = 0ULL;
        CHECK(cam_prov_ctrl_acquire(&ctrl, "t12c_cli", &lid, NULL) == 0, "T12C acquire");
        CHECK(cam_prov_ctrl_release(&ctrl, lid) == 0, "T12C release");

        /* All 6 slots exit on SIGTERM, but escaped grandchild 55555 stays in cgroup.procs */
        CHECK(cam_prov_ctrl_begin_reclaim_nb(&ctrl, false) == 0, "T12C begin reclaim");
        struct cam_prov_snapshot snap;
        cam_prov_ctrl_get_snapshot(&ctrl, &snap);
        CHECK(snap.state == CAM_PROV_STATE_STOPPING && snap.resident_procs == 0u && snap.reclaim_count == 0ULL,
              "T12C refuses IDLE/resident=0 while escaped PID 55555 remains in cam_provider cgroup.procs");

        /* Advance past stop_grace_ms -> secondary SIGKILL wipes escaped PID 55555 */
        tc.base.clock_ms += 150ULL;
        CHECK(cam_prov_ctrl_tick(&ctrl) == 2, "T12C secondary SIGKILL cleared escaped cgroup PID -> IDLE");
        cam_prov_ctrl_get_snapshot(&ctrl, &snap);
        CHECK(snap.state == CAM_PROV_STATE_IDLE && snap.reclaim_count == 1ULL && tc.cg_sigkill_calls >= 1,
              "T12C escaped cgroup PID received SIGKILL and reclaim succeeded");

        cam_prov_ctrl_destroy(&ctrl);
        mock_env_destroy(&tc.base);
        (void)unlink(cg_p);
        cleanup_fake_assets(&a);
    }

    /* 12D: Real OS forked grandchild listed in fake cam_provider/cgroup.procs is killed by SIGKILL */
    {
        struct fake_assets a;
        setup_fake_assets(&a, td, "t12d", true);
        struct cam_prov_config cfg;
        populate_cfg_from_assets(&cfg, &a, false);
        cfg.isolate_mount_ns = false; /* unprivileged host test cannot unshare(CLONE_NEWNS) */
        cfg.vndservicemanager_bin[0] = '\0';
        cfg.allocator_bin[0] = '\0';
        cfg.stop_grace_ms = 100u;

        /* Fork a real OS grandchild detached into its own pgrp (simulating escaped helper) */
        pid_t gc = fork();
        CHECK(gc >= 0, "T12D fork escaped grandchild");
        if (gc == 0) {
            (void)setpgid(0, 0);
            signal(SIGTERM, SIG_IGN);
            for (;;) pause();
            _exit(0);
        }
        (void)setpgid(gc, gc);

        char cg_p[256], cg_txt[64];
        snprintf(cg_p, sizeof(cg_p), "%s/real_cg.procs", a.root);
        snprintf(cg_txt, sizeof(cg_txt), "%d\n", (int)gc);
        write_file_mode(cg_p, cg_txt, 0644);

        struct cam_prov_sys_ops ops;
        cam_prov_default_sys_ops(&ops);
        ops.mount_binderfs = e2e_mock_mount;
        ops.umount_binderfs = e2e_mock_umount;
        ops.probe_aidl_service = e2e_mock_probe_ok;
        ops.log_line = mock_log_silent;

        struct cam_prov_ctrl ctrl;
        CHECK(cam_prov_ctrl_init(&ctrl, &cfg, &ops, NULL) == 0, "T12D init real ops");
        cam_prov_ctrl_set_cgroup_procs_path(&ctrl, cg_p);

        uint64_t lid = 0ULL;
        CHECK(cam_prov_ctrl_acquire(&ctrl, "t12d_real", &lid, NULL) == 0, "T12D real acquire");
        CHECK(cam_prov_ctrl_release(&ctrl, lid) == 0, "T12D real release");
        CHECK(cam_prov_ctrl_reclaim_now(&ctrl, false) == 0, "T12D real reclaim killed slots + cgroup grandchild");

        int wst = 0;
        (void)waitpid(gc, &wst, WNOHANG);
        bool gc_dead = (kill(gc, 0) != 0 && errno == ESRCH);
        if (!gc_dead) {
            (void)kill(gc, SIGKILL);
            (void)waitpid(gc, &wst, 0);
        }
        CHECK(gc_dead, "T12D escaped SIGTERM-ignoring real grandchild killed via cam_provider/cgroup.procs SIGKILL");

        cam_prov_ctrl_destroy(&ctrl);
        (void)unlink(cg_p);
        cleanup_fake_assets(&a);
    }

    /* 12E (P0-1): Pinned cam_provider cgroup dirfd survives path switch / old-path ENOENT shadowing
     * (simulating pivot_root + empty /dev tmpfs), AND armed ENOENT path is NEVER silently swallowed. */
    {
        struct fake_assets a;
        setup_fake_assets(&a, td, "t12e", true);
        struct cam_prov_config cfg;
        populate_cfg_from_assets(&cfg, &a, false);
        cfg.isolate_mount_ns = false; /* unprivileged host test cannot unshare(CLONE_NEWNS) */
        cfg.vndservicemanager_bin[0] = '\0';
        cfg.allocator_bin[0] = '\0';
        cfg.stop_grace_ms = 100u;

        char old_root[220], moved_root[220], cam_cg_dir[256], moved_procs[280], orig_procs[280];
        snprintf(old_root, sizeof(old_root), "%s/old_dev_pids", a.root);
        snprintf(moved_root, sizeof(moved_root), "%s/detached_pids", a.root);
        snprintf(cam_cg_dir, sizeof(cam_cg_dir), "%s/cam_provider", old_root);
        snprintf(moved_procs, sizeof(moved_procs), "%s/cam_provider/cgroup.procs", moved_root);
        snprintf(orig_procs, sizeof(orig_procs), "%s/cgroup.procs", cam_cg_dir);
        (void)mkdir(old_root, 0755);
        (void)mkdir(cam_cg_dir, 0755);
        write_file_mode(orig_procs, "", 0644);

        int dirfd = open(cam_cg_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        CHECK(dirfd >= 0, "T12E open cam_provider dirfd O_DIRECTORY|O_CLOEXEC");
        int dflags = (dirfd >= 0) ? fcntl(dirfd, F_GETFD, 0) : -1;
        CHECK(dflags >= 0 && (dflags & FD_CLOEXEC) != 0, "T12E dirfd has FD_CLOEXEC");

        /* Simulate step3 empty /dev tmpfs + step6 pivot_root detaching old mount tree */
        CHECK(rename(old_root, moved_root) == 0, "T12E detach old_dev_pids tree");
        CHECK(mkdir(old_root, 0755) == 0, "T12E shadow old_dev_pids with empty dir");
        CHECK(open(orig_procs, O_RDONLY | O_CLOEXEC) < 0 && errno == ENOENT,
              "T12E old path strictly returns ENOENT after path switch");

        /* Fork real escaped grandchild and write its PID into moved cgroup.procs */
        pid_t gc = fork();
        CHECK(gc >= 0, "T12E fork escaped grandchild");
        if (gc == 0) {
            (void)setpgid(0, 0);
            signal(SIGTERM, SIG_IGN);
            for (;;) pause();
            _exit(0);
        }
        (void)setpgid(gc, gc);
        char cg_txt[64];
        snprintf(cg_txt, sizeof(cg_txt), "%d\n", (int)gc);
        write_file_mode(moved_procs, cg_txt, 0644);

        struct cam_prov_sys_ops ops;
        cam_prov_default_sys_ops(&ops);
        ops.mount_binderfs = e2e_mock_mount;
        ops.umount_binderfs = e2e_mock_umount;
        ops.probe_aidl_service = e2e_mock_probe_ok;
        ops.log_line = mock_log_silent;

        struct cam_prov_ctrl ctrl;
        CHECK(cam_prov_ctrl_init(&ctrl, &cfg, &ops, NULL) == 0, "T12E init");
        CHECK(cam_prov_ctrl_set_cgroup_dirfd(&ctrl, dirfd) == 0, "T12E arm pinned dirfd");
        close(dirfd); /* ctrl holds its own F_DUPFD_CLOEXEC copy */

        uint64_t lid = 0ULL;
        struct cam_prov_snapshot snap;
        CHECK(cam_prov_ctrl_acquire(&ctrl, "t12e_dirfd", &lid, &snap) == 0, "T12E acquire");
        CHECK(cam_prov_ctrl_release(&ctrl, lid) == 0, "T12E release");
        CHECK(cam_prov_ctrl_reclaim_now(&ctrl, false) == 0, "T12E reclaim via pinned dirfd");
        cam_prov_ctrl_get_snapshot(&ctrl, &snap);

        int wst = 0;
        (void)waitpid(gc, &wst, WNOHANG);
        bool gc_dead = (kill(gc, 0) != 0 && errno == ESRCH);
        if (!gc_dead) {
            (void)kill(gc, SIGKILL);
            (void)waitpid(gc, &wst, 0);
        }
        CHECK(gc_dead && snap.cgroup_io_err_count == 0ULL,
              "T12E pinned dirfd penetrated path switch, killed grandchild, cgroup_io_err_count == 0");

        /* Negative: armed controller with missing ENOENT path MUST NOT swallow ENOENT */
        struct t12_eperm_ctx neg_tc;
        memset(&neg_tc, 0, sizeof(neg_tc));
        mock_env_init(&neg_tc.base);
        struct cam_prov_sys_ops nops = make_t12_ops();
        struct cam_prov_ctrl nctrl;
        CHECK(cam_prov_ctrl_init(&nctrl, &cfg, &nops, &neg_tc) == 0, "T12E neg init");
        cam_prov_ctrl_set_cgroup_procs_path(&nctrl, orig_procs); /* guaranteed ENOENT */
        uint64_t nlid = 0ULL;
        CHECK(cam_prov_ctrl_acquire(&nctrl, "t12e_neg", &nlid, NULL) == 0, "T12E neg acquire");
        CHECK(cam_prov_ctrl_release(&nctrl, nlid) == 0, "T12E neg release");
        CHECK(cam_prov_ctrl_reclaim_now(&nctrl, false) == 0, "T12E neg reclaim");
        struct cam_prov_snapshot nsnap;
        cam_prov_ctrl_get_snapshot(&nctrl, &nsnap);
        CHECK(nsnap.cgroup_io_err_count > 0ULL && strstr(neg_tc.logs, "ERROR cgroup_scan") != NULL,
              "T12E armed ENOENT path NOT swallowed: cgroup_io_err_count > 0 and ERROR logged");

        cam_prov_ctrl_destroy(&nctrl);
        mock_env_destroy(&neg_tc.base);
        cam_prov_ctrl_destroy(&ctrl);
        (void)unlink(moved_procs);
        (void)rmdir(old_root);
        char moved_cam[256];
        snprintf(moved_cam, sizeof(moved_cam), "%s/cam_provider", moved_root);
        (void)rmdir(moved_cam);
        (void)rmdir(moved_root);
        cleanup_fake_assets(&a);
    }

    /* 12F (P0-2): count_live_cgroup_procs_locked MUST skip slot_pids[] so a zombie slot
     * listed in cgroup.procs keeps its exact SIGABRT wstatus via reap_slot_reclaim_locked()
     * (waitid WNOWAIT -> kill(-pid, SIGKILL) -> waitpid) instead of unknown(ECHILD). */
    {
        struct fake_assets a;
        setup_fake_assets(&a, td, "t12f", true);
        struct cam_prov_config cfg;
        populate_cfg_from_assets(&cfg, &a, false);
        cfg.isolate_mount_ns = false; /* unprivileged host test cannot unshare(CLONE_NEWNS) */
        cfg.vndservicemanager_bin[0] = '\0';
        cfg.allocator_bin[0] = '\0';
        cfg.stop_grace_ms = 200u;

        char cg_dir[240], cg_p[272];
        snprintf(cg_dir, sizeof(cg_dir), "%s/t12f_cg", a.root);
        (void)mkdir(cg_dir, 0755);
        snprintf(cg_p, sizeof(cg_p), "%s/cgroup.procs", cg_dir);
        write_file_mode(cg_p, "", 0644);

        struct t11_log_capture lc;
        memset(&lc, 0, sizeof(lc));
        pthread_mutex_init(&lc.mu, NULL);

        struct cam_prov_sys_ops ops;
        cam_prov_default_sys_ops(&ops);
        ops.mount_binderfs = e2e_mock_mount;
        ops.umount_binderfs = e2e_mock_umount;
        ops.probe_aidl_service = e2e_mock_probe_ok;
        ops.log_line = t11_log_fn;

        struct cam_prov_ctrl ctrl;
        CHECK(cam_prov_ctrl_init(&ctrl, &cfg, &ops, &lc) == 0, "T12F init");
        int dfd = open(cg_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        CHECK(dfd >= 0 && cam_prov_ctrl_set_cgroup_dirfd(&ctrl, dfd) == 0, "T12F set cgroup dirfd");
        if (dfd >= 0) close(dfd);

        uint64_t lid = 0ULL;
        struct cam_prov_snapshot snap;
        CHECK(cam_prov_ctrl_acquire(&ctrl, "t12f_wstatus", &lid, &snap) == 0, "T12F acquire");
        pid_t prov_pid = snap.slot_pids[CAM_SLOT_PROVIDER];
        CHECK(prov_pid > 1, "T12F provider pid valid");

        /* Enroll provider slot PID in cgroup.procs, then crash it with SIGABRT -> real zombie */
        char cg_txt[64];
        snprintf(cg_txt, sizeof(cg_txt), "%d\n", (int)prov_pid);
        write_file_mode(cg_p, cg_txt, 0644);
        CHECK(kill(prov_pid, SIGABRT) == 0, "T12F send SIGABRT to provider slot");

        /* Wait until provider is a true kernel zombie ('Z' in /proc/<pid>/stat) */
        bool is_zombie = false;
        char stat_p[64];
        snprintf(stat_p, sizeof(stat_p), "/proc/%d/stat", (int)prov_pid);
        for (int tries = 0; tries < 200; tries++) {
            int sfd = open(stat_p, O_RDONLY | O_CLOEXEC);
            if (sfd >= 0) {
                char sb[256] = {0};
                ssize_t nr = read(sfd, sb, sizeof(sb) - 1u);
                close(sfd);
                if (nr > 0) {
                    char *rp = strrchr(sb, ')');
                    if (rp && rp[1] == ' ' && rp[2] == 'Z') {
                        is_zombie = true;
                        break;
                    }
                }
            }
            usleep(5000);
        }
        CHECK(is_zombie, "T12F provider slot reached zombie state while listed in cgroup.procs");

        /* Directly invoke begin_reclaim_nb(force=true) -> stop_begin_locked() calls
         * count_live_cgroup_procs_locked() BEFORE reap_slot_reclaim_locked()! */
        CHECK(cam_prov_ctrl_begin_reclaim_nb(&ctrl, true) == 0, "T12F begin_reclaim_nb(force=true)");
        for (int tries = 0; tries < 100; tries++) {
            (void)cam_prov_ctrl_tick(&ctrl);
            cam_prov_ctrl_get_snapshot(&ctrl, &snap);
            if (snap.state == CAM_PROV_STATE_IDLE) break;
            usleep(10000);
        }
        CHECK(snap.state == CAM_PROV_STATE_IDLE && snap.resident_procs == 0u,
              "T12F reclaimed cleanly to IDLE");
        CHECK(ctrl.slot_last_reaped_valid[CAM_SLOT_PROVIDER] &&
              WIFSIGNALED(ctrl.slot_last_wstatus[CAM_SLOT_PROVIDER]) &&
              WTERMSIG(ctrl.slot_last_wstatus[CAM_SLOT_PROVIDER]) == SIGABRT,
              "T12F preserved exact SIGABRT wstatus on slot_pids[PROVIDER] (not stolen by cgroup scan)");
        pthread_mutex_lock(&lc.mu);
        CHECK(strstr(lc.buf, "WIFEXITED=0 WIFSIGNALED=1 term_sig=6") != NULL,
              "T12F log records WIFSIGNALED=1 term_sig=6");
        CHECK(strstr(lc.buf, "unknown(ECHILD)") == NULL,
              "T12F log has ZERO unknown(ECHILD) stolen-zombie corruption");
        pthread_mutex_unlock(&lc.mu);

        cam_prov_ctrl_destroy(&ctrl);
        pthread_mutex_destroy(&lc.mu);
        (void)unlink(cg_p);
        (void)rmdir(cg_dir);
        cleanup_fake_assets(&a);
    }

    /* 12G (P1-1): TSan concurrent wake test - setting stop_reclaim_stuck_warned broadcasts ctrl->cv
     * so a follower thread blocked in acquire_ex(STARTING -> STOPPING) wakes immediately (no deadlock). */
    {
        struct fake_assets a;
        setup_fake_assets(&a, td, "t12g", false);
        struct cam_prov_config cfg;
        populate_cfg_from_assets(&cfg, &a, false);
        cfg.start_timeout_ms = 200u;
        cfg.stop_grace_ms = 100u;
        cfg.probe_interval_ms = 10u;

        struct t12_eperm_ctx tc;
        memset(&tc, 0, sizeof(tc));
        mock_env_init(&tc.base);
        tc.base.probe_always_fail = true; /* force startup timeout -> STOPPING */
        tc.inject_sig_err = -EPERM; /* force reclaim stuck -> stop_reclaim_stuck_warned = true */
        struct cam_prov_sys_ops ops = make_t12_ops();

        struct cam_prov_ctrl ctrl;
        CHECK(cam_prov_ctrl_init(&ctrl, &cfg, &ops, &tc) == 0, "T12G init");
        cam_prov_ctrl_set_cgroup_procs_path(&ctrl, NULL);

        /* Start non-blocking wave so state == STARTING without sync leader drain */
        uint64_t lid0 = 0ULL;
        bool pending0 = false;
        CHECK(cam_prov_ctrl_begin_acquire_nb(&ctrl, "t12g_leader_nb", false, &lid0, &pending0, NULL) == 0 && pending0,
              "T12G non-blocking leader entered STARTING");

        struct t12g_follower_arg farg = { &ctrl, 0, 0, 0ULL };
        pthread_t ftid;
        CHECK(pthread_create(&ftid, NULL, t12g_follower_thread_fn, &farg) == 0, "T12G spawn follower");

        /* Wait until follower coalesced onto STARTING condvar */
        for (int tries = 0; tries < 200; tries++) {
            struct cam_prov_snapshot s;
            cam_prov_ctrl_get_snapshot(&ctrl, &s);
            if (s.singleflight_coalesced_count >= 1ULL) break;
            usleep(5000);
        }

        /* 1. Trigger startup timeout -> STOPPING (stop_begin_locked broadcasts cv -> follower moves to STOPPING wait) */
        pthread_mutex_lock(&tc.base.mu);
        tc.base.clock_ms += 250ULL;
        pthread_mutex_unlock(&tc.base.mu);
        (void)cam_prov_ctrl_tick(&ctrl);
        usleep(20000);
        CHECK(__atomic_load_n(&farg.done, __ATOMIC_ACQUIRE) == 0,
              "T12G follower waits in STOPPING before stuck_warned");

        /* 2. Past stop_grace_ms -> first SIGKILL attempt under -EPERM */
        pthread_mutex_lock(&tc.base.mu);
        tc.base.clock_ms += 150ULL;
        pthread_mutex_unlock(&tc.base.mu);
        (void)cam_prov_ctrl_tick(&ctrl);
        usleep(20000);

        /* 3. Past SIGKILL retry deadline -> sets stop_reclaim_stuck_warned=true & MUST broadcast ctrl->cv! */
        pthread_mutex_lock(&tc.base.mu);
        tc.base.clock_ms += 600ULL;
        pthread_mutex_unlock(&tc.base.mu);
        (void)cam_prov_ctrl_tick(&ctrl);

        bool woke = false;
        for (int tries = 0; tries < 200; tries++) {
            if (__atomic_load_n(&farg.done, __ATOMIC_ACQUIRE) != 0) {
                woke = true;
                break;
            }
            usleep(5000);
        }
        CHECK(woke, "T12G follower woken immediately when stop_reclaim_stuck_warned broadcast ctrl->cv (zero deadlock)");
        if (!woke) {
            pthread_mutex_lock(&tc.base.mu);
            tc.inject_sig_err = 0;
            tc.base.clock_ms += 600ULL;
            pthread_mutex_unlock(&tc.base.mu);
            (void)cam_prov_ctrl_tick(&ctrl);
        }
        pthread_join(ftid, NULL);
        CHECK(farg.rc == -ETIMEDOUT && farg.lid == 0ULL,
              "T12G woken follower returned exact -ETIMEDOUT");

        /* Clean up remaining stuck slots (advance past 2s backoff) */
        pthread_mutex_lock(&tc.base.mu);
        tc.inject_sig_err = 0;
        tc.base.clock_ms += 2050ULL;
        pthread_mutex_unlock(&tc.base.mu);
        (void)cam_prov_ctrl_tick(&ctrl);

        cam_prov_ctrl_destroy(&ctrl);
        mock_env_destroy(&tc.base);
        cleanup_fake_assets(&a);
    }

    /* 12H (P1-2): default_spawn_service unconditionally arms PR_SET_PDEATHSIG=SIGTERM
     * after credential/caps setup and delivers SIGTERM when parent dies. */
    {
        char pd_dir[200], pd_pidf[240], pd_sigf[240], pd_mark[240];
        snprintf(pd_dir, sizeof(pd_dir), "%s/t12h_pd", td);
        (void)mkdir(pd_dir, 0755);
        snprintf(pd_pidf, sizeof(pd_pidf), "%s/gc.pid", pd_dir);
        snprintf(pd_sigf, sizeof(pd_sigf), "%s/gc.pdsig", pd_dir);
        snprintf(pd_mark, sizeof(pd_mark), "%s/gc.term", pd_dir);

        char self_exe[512];
        ssize_t elen = readlink("/proc/self/exe", self_exe, sizeof(self_exe) - 1u);
        CHECK(elen > 0, "T12H resolve /proc/self/exe");
        if (elen > 0) {
            self_exe[(size_t)elen] = '\0';
            char arg_spec[800];
            snprintf(arg_spec, sizeof(arg_spec), "--pdeathsig-child=%s|%s|%s", pd_pidf, pd_sigf, pd_mark);

            pid_t mp = fork();
            CHECK(mp >= 0, "T12H fork middle parent");
            if (mp == 0) {
                struct cam_prov_sys_ops dops;
                cam_prov_default_sys_ops(&dops);
                struct cam_prov_spawn_req req;
                memset(&req, 0, sizeof(req));
                req.slot = CAM_SLOT_PROVIDER;
                req.name = "pdeath_default_spawn";
                req.bin_path = self_exe;
                req.arg1 = arg_spec;
                req.uid = geteuid();
                req.gid = getegid();
                req.caps_mask = (1ULL << 23); /* CAP_SYS_NICE */
                req.isolate_mount_ns = false;
                pid_t gc = dops.spawn_service(&req, NULL);
                if (gc <= 1) _exit(2);
                for (;;) pause();
                _exit(0);
            }

            pid_t gc_pid = -1;
            int got_pdsig = -1;
            for (int tries = 0; tries < 300; tries++) {
                int pfd = open(pd_pidf, O_RDONLY | O_CLOEXEC);
                int sfd = open(pd_sigf, O_RDONLY | O_CLOEXEC);
                if (pfd >= 0 && sfd >= 0) {
                    char pb[32] = {0}, sb[32] = {0};
                    ssize_t np = read(pfd, pb, sizeof(pb) - 1u);
                    ssize_t ns = read(sfd, sb, sizeof(sb) - 1u);
                    close(pfd);
                    close(sfd);
                    if (np > 0 && ns > 0) {
                        long pv = strtol(pb, NULL, 10);
                        long sv = strtol(sb, NULL, 10);
                        if (pv > 1L) {
                            gc_pid = (pid_t)pv;
                            got_pdsig = (int)sv;
                            break;
                        }
                    }
                } else {
                    if (pfd >= 0) close(pfd);
                    if (sfd >= 0) close(sfd);
                }
                usleep(5000);
            }
            CHECK(gc_pid > 1 && got_pdsig == SIGTERM,
                  "T12H default_spawn_service child observes PR_GET_PDEATHSIG == SIGTERM");

            (void)kill(mp, SIGKILL);
            int mp_st = 0;
            (void)waitpid(mp, &mp_st, 0);

            bool got_term = false, gc_gone = false;
            for (int tries = 0; tries < 300; tries++) {
                if (!got_term && access(pd_mark, F_OK) == 0) got_term = true;
                if (gc_pid > 1 && kill(gc_pid, 0) != 0 && errno == ESRCH) gc_gone = true;
                if (got_term && gc_gone) break;
                usleep(5000);
            }
            if (gc_pid > 1 && !gc_gone) (void)kill(gc_pid, SIGKILL);
            CHECK(got_term && gc_gone,
                  "T12H default_spawn_service delivered SIGTERM and terminated child on parent death");
        }
        (void)unlink(pd_mark);
        (void)unlink(pd_sigf);
        (void)unlink(pd_pidf);
        (void)rmdir(pd_dir);
    }
}

struct gcb_test_ctx {
    struct mock_env base;
    bool gcb_probe_ready;
    int gcb_probe_calls;
    int gcb_spawn_order;
    int prov_spawn_order;
    int spawn_seq;
    uid_t gcb_uid;
    gid_t gcb_gid;
    uint64_t gcb_caps;
    bool gcb_ld_null;
    char gcb_secon[64];
};

static pid_t gcb_mock_spawn(const struct cam_prov_spawn_req *req, void *ctx)
{
    struct gcb_test_ctx *gc = (struct gcb_test_ctx *)ctx;
    pthread_mutex_lock(&gc->base.mu);
    gc->spawn_seq++;
    if (req->slot == CAM_SLOT_GCB) {
        gc->gcb_spawn_order = gc->spawn_seq;
        gc->gcb_uid = req->uid;
        gc->gcb_gid = req->gid;
        gc->gcb_caps = req->caps_mask;
        gc->gcb_ld_null = (req->ld_library_path == NULL);
        snprintf(gc->gcb_secon, sizeof(gc->gcb_secon), "%s", req->secon ? req->secon : "");
    } else if (req->slot == CAM_SLOT_PROVIDER) {
        gc->prov_spawn_order = gc->spawn_seq;
    }
    pthread_mutex_unlock(&gc->base.mu);
    return mock_spawn_service(req, &gc->base);
}

static int gcb_mock_probe(const char *dir, const char *name, void *ctx)
{
    (void)dir;
    struct gcb_test_ctx *gc = (struct gcb_test_ctx *)ctx;
    pthread_mutex_lock(&gc->base.mu);
    if (strcmp(name, CAM_PROV_AIDL_GCB_NAME) == 0) {
        gc->gcb_probe_calls++;
        int rc = gc->gcb_probe_ready ? 0 : -EAGAIN;
        pthread_mutex_unlock(&gc->base.mu);
        return rc;
    }
    pthread_mutex_unlock(&gc->base.mu);
    return 0;
}

static void test_t13_b000033_d1_gcb_service_lifecycle(const char *td)
{
    struct fake_assets a;
    setup_fake_assets(&a, td, "t13", false);

    char gcb_bin[208];
    snprintf(gcb_bin, sizeof(gcb_bin), "%s/gcb-service-default", a.root);

    /* 1. Config parser validates gcb_bin & require_gcb_probe (including unsafe path rejection) */
    {
        char c_gcb_ok[208], c_gcb_bad[208];
        snprintf(c_gcb_ok, sizeof(c_gcb_ok), "%s/gcb_ok.conf", a.root);
        snprintf(c_gcb_bad, sizeof(c_gcb_bad), "%s/gcb_bad.conf", a.root);
        write_file_mode(c_gcb_ok, "enable=1\ngcb_bin=none\nrequire_gcb_probe=0\n", 0644);
        write_file_mode(c_gcb_bad, "enable=1\ngcb_bin=/vendor/../bin/gcb\n", 0644);
        struct cam_prov_config cfg_p;
        CHECK(cam_prov_config_load_file(c_gcb_ok, &cfg_p) == 0 && cfg_p.gcb_bin[0] == '\0' && !cfg_p.require_gcb_probe,
              "T13 gcb_bin=none and require_gcb_probe=0 parsed cleanly");
        CHECK(cam_prov_config_load_file(c_gcb_bad, &cfg_p) == -EINVAL,
              "T13 unsafe path traversal in gcb_bin rejected Fail-Closed");
        (void)unlink(c_gcb_ok);
        (void)unlink(c_gcb_bad);
    }

    /* 2. Preflight Fail-Closed when require_gcb_probe=1 and gcb_bin is missing (0 spawned procs) */
    struct cam_prov_config cfg;
    populate_cfg_from_assets(&cfg, &a, false);
    snprintf(cfg.gcb_bin, sizeof(cfg.gcb_bin), "%s", gcb_bin);
    cfg.require_gcb_probe = true;
    {
        struct cam_prov_preflight_report rep;
        CHECK(cam_prov_preflight_assets(&cfg, &rep) == -ENOENT &&
              !rep.gcb_bin_ok && strcmp(rep.reason, "missing_gcb_bin") == 0,
              "T13 preflight rejects missing gcb_bin Fail-Closed when require_gcb_probe=1");
    }

    /* 3. Create gcb_bin; verify IGcb/default probe blocks READY until GCB registers, then
     *    reclaims ALL slots including CAM_SLOT_GCB back to resident=0 */
    write_file_mode(gcb_bin, "#!/bin/sh\nexit 0\n", 0755);
    struct gcb_test_ctx gc;
    memset(&gc, 0, sizeof(gc));
    mock_env_init(&gc.base);
    gc.gcb_probe_ready = false;

    struct cam_prov_sys_ops ops = make_mock_ops();
    ops.spawn_service = gcb_mock_spawn;
    ops.probe_aidl_service = gcb_mock_probe;

    struct cam_prov_ctrl ctrl;
    CHECK(cam_prov_ctrl_init(&ctrl, &cfg, &ops, &gc) == 0, "T13 ctrl init");

    /* 3a. Non-blocking acquire stays STARTING while IGcb/default returns -EAGAIN */
    uint64_t lid = 0ULL;
    bool pending = false;
    struct cam_prov_snapshot snap;
    CHECK(cam_prov_ctrl_begin_acquire_nb(&ctrl, "d1_gcb", false, &lid, &pending, &snap) == 0 && pending,
          "T13 acquire_nb remains STARTING while IGcb/default probe returns -EAGAIN");
    CHECK(gc.gcb_probe_calls >= 1 && gc.gcb_spawn_order > 0 && gc.gcb_spawn_order < gc.prov_spawn_order,
          "T13 CAM_SLOT_GCB spawned strictly BEFORE CAM_SLOT_PROVIDER and probed via IGcb/default");
    CHECK(gc.gcb_uid == 1000u && gc.gcb_gid == 1000u && gc.gcb_caps == 0ULL && gc.gcb_ld_null &&
          strcmp(gc.gcb_secon, "u:r:dijun_sidecar_cam:s0") == 0,
          "T13 CAM_SLOT_GCB spawned with uid=1000 gid=1000 caps=0 NULL ld_library_path secon=dijun_sidecar_cam");

    /* 3b. Once IGcb/default reports READY, bounded ticks probe gcb_ready then bg_ready -> READY with resident=5 */
    gc.gcb_probe_ready = true;
    for (int t = 0; t < 4; t++) {
        gc.base.clock_ms += 25ULL;
        (void)cam_prov_ctrl_tick(&ctrl);
        cam_prov_ctrl_get_snapshot(&ctrl, &snap);
        if (snap.state == CAM_PROV_STATE_READY) break;
    }
    CHECK(snap.state == CAM_PROV_STATE_READY && snap.resident_procs == 5u &&
          snap.slot_pids[CAM_SLOT_GCB] > 1 && snap.slot_pids[CAM_SLOT_PROVIDER] > 1,
          "T13 READY with 5 slots (sm, vndsm, alloc, gcb, provider)");

    /* 3c. Idle reclaim cleanly tears down ALL 5 slots incl. CAM_SLOT_GCB -> resident=0 */
    if (snap.state == CAM_PROV_STATE_READY) {
        CHECK(cam_prov_ctrl_acquire(&ctrl, "d1_gcb2", &lid, &snap) == 0, "T13 acquire lease on READY stack");
        CHECK(cam_prov_ctrl_release(&ctrl, lid) == 0, "T13 release lease");
        gc.base.clock_ms += 300ULL;
        CHECK(cam_prov_ctrl_tick(&ctrl) == 2, "T13 idle timeout triggers full Layer-4 reclaim");
        cam_prov_ctrl_get_snapshot(&ctrl, &snap);
        CHECK(snap.state == CAM_PROV_STATE_IDLE && snap.resident_procs == 0u &&
              snap.slot_pids[CAM_SLOT_GCB] <= 0 && !snap.binderfs_mounted,
              "T13 reclaimed cleanly to IDLE resident=0 (zero GCB orphan)");

        /* 4. Runtime CAM_SLOT_GCB crash triggers immediate full teardown + BACKOFF */
        CHECK(cam_prov_ctrl_acquire(&ctrl, "d1_gcb_crash", &lid, &snap) == 0, "T13 second acquire");
        pid_t gcb_pid = snap.slot_pids[CAM_SLOT_GCB];
        CHECK(gcb_pid > 1 && cam_prov_ctrl_on_child_reaped(&ctrl, gcb_pid, 9),
              "T13 on_child_reaped catches critical CAM_SLOT_GCB crash");
        cam_prov_ctrl_get_snapshot(&ctrl, &snap);
        CHECK(snap.state == CAM_PROV_STATE_BACKOFF && snap.resident_procs == 0u && snap.active_leases == 0u,
              "T13 critical GCB crash tears down entire stack to resident=0 + BACKOFF");
    }

    /* 5. Verify default_spawn_service() supplementary GID table includes GID 1003 (graphics)
     *    matching dijun_sidecar_init.c cam_prov_gids[], with zero root GID (0) and no duplicates */
    {
        static const gid_t expected_gids[] = {
            1000, 1003, 1004, 1005, 1006, 1007, 1013, 1026, 1047, 3010, 3012, 3028, 3090
        };
        size_t ngids = 0u;
        const gid_t *gids = cam_prov_default_cam_gids(&ngids);
        bool has_1003 = false;
        bool has_root = false;
        bool has_dup = false;
        bool exact_match = (gids != NULL && ngids == sizeof(expected_gids) / sizeof(expected_gids[0]));
        for (size_t i = 0u; gids != NULL && i < ngids; ++i) {
            if (gids[i] == CAM_PROV_GRAPHICS_GID) has_1003 = true;
            if (gids[i] == 0u) has_root = true;
            if (exact_match && gids[i] != expected_gids[i]) exact_match = false;
            for (size_t j = i + 1u; j < ngids; ++j) {
                if (gids[i] == gids[j]) has_dup = true;
            }
        }
        CHECK(has_1003 && !has_root && !has_dup && exact_match,
              "T13 default_spawn_service cam_gids[] includes GID 1003 (graphics) with exact 13-GID sidecar parity");
    }

    cam_prov_ctrl_destroy(&ctrl);
    mock_env_destroy(&gc.base);
    (void)unlink(gcb_bin);
    cleanup_fake_assets(&a);
}

/* ==================== T14 (b000036 P0-2): RLIMIT_CORE=0, D/Z health & reclaim backoff ==================== */

static int maybe_run_core_limit_child_mode(int argc, char **argv)
{
    if (argc < 2 || strncmp(argv[1], "--core-limit-child=", 19) != 0) return -1;
    char spec[800];
    snprintf(spec, sizeof(spec), "%s", argv[1] + 19);
    char *s1 = strchr(spec, '|');
    if (!s1) _exit(2);
    *s1++ = '\0';
    char *s2 = strchr(s1, '|');
    if (!s2) _exit(2);
    *s2++ = '\0';

    char core_soft[64] = "missing";
    char core_hard[64] = "missing";
    int lfd = open("/proc/self/limits", O_RDONLY | O_CLOEXEC);
    if (lfd >= 0) {
        char lbuf[4096];
        ssize_t n = read(lfd, lbuf, sizeof(lbuf) - 1u);
        close(lfd);
        if (n > 0) {
            lbuf[(size_t)n] = '\0';
            char *line = strstr(lbuf, "Max core file size");
            if (line) {
                char *p = line + strlen("Max core file size");
                while (*p == ' ' || *p == '\t') p++;
                char *sp = p;
                while (*sp && *sp != ' ' && *sp != '\t' && *sp != '\n') sp++;
                size_t sl = (size_t)(sp - p);
                if (sl > 0u && sl < sizeof(core_soft)) {
                    memcpy(core_soft, p, sl);
                    core_soft[sl] = '\0';
                }
                while (*sp == ' ' || *sp == '\t') sp++;
                char *hp = sp;
                while (*hp && *hp != ' ' && *hp != '\t' && *hp != '\n') hp++;
                size_t hl = (size_t)(hp - sp);
                if (hl > 0u && hl < sizeof(core_hard)) {
                    memcpy(core_hard, sp, hl);
                    core_hard[hl] = '\0';
                }
            }
        }
    }

    int dumpable = prctl(PR_GET_DUMPABLE, 0, 0, 0, 0);
    int pdsig = 0;
    (void)prctl(PR_GET_PDEATHSIG, &pdsig, 0, 0, 0);

    char rep[256];
    snprintf(rep, sizeof(rep), "core_soft=%s core_hard=%s dumpable=%d pdeathsig=%d\n",
             core_soft, core_hard, dumpable, pdsig);
    write_file_mode(s1, rep, 0644);
    char pidb[32];
    snprintf(pidb, sizeof(pidb), "%d\n", (int)getpid());
    write_file_mode(spec, pidb, 0644);

    for (int i = 0; i < 2000; i++) {
        if (access(s2, F_OK) == 0) break;
        usleep(2000);
    }
    abort();
    _exit(99);
}

static bool parse_proc_limits_core_zero(const char *limits_path)
{
    int fd = open(limits_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    char buf[4096];
    ssize_t n = read(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (n <= 0) return false;
    buf[(size_t)n] = '\0';
    char *line = strstr(buf, "Max core file size");
    if (!line) return false;
    char soft[64] = {0}, hard[64] = {0};
    if (sscanf(line + strlen("Max core file size"), "%63s %63s", soft, hard) != 2) {
        return false;
    }
    return strcmp(soft, "0") == 0 && strcmp(hard, "0") == 0;
}

struct t14a_spawn_ctx {
    char self_exe[512];
    char arg_spec[800];
    pid_t (*real_spawn)(const struct cam_prov_spawn_req *req, void *ctx);
};

static pid_t t14a_wrap_spawn(const struct cam_prov_spawn_req *req, void *ctx)
{
    struct t14a_spawn_ctx *tc = (struct t14a_spawn_ctx *)ctx;
    struct cam_prov_spawn_req m = *req;
    if (req->slot == CAM_SLOT_PROVIDER) {
        m.bin_path = tc->self_exe;
        m.arg1 = tc->arg_spec;
        m.uid = geteuid();
        m.gid = getegid();
        m.caps_mask = 0ULL;
        m.isolate_mount_ns = false;
    } else {
        m.uid = geteuid();
        m.gid = getegid();
        m.caps_mask = 0ULL;
        m.isolate_mount_ns = false;
    }
    return tc->real_spawn(&m, NULL);
}

static uint64_t monotonic_ms_now(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ULL;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

struct t14_stat_ctx {
    struct mock_env base;
    char prov_state;
    char prov_wchan[64];
    int stat_calls;
    bool ignore_sigkill;
    bool hold_zombie_unreaped;
    char logs[16384];
    size_t log_len;
    uint64_t stuck_log_times[16];
    size_t stuck_log_cnt;
};

static uint64_t t14_now_ms(void *ctx) { return mock_now_ms(&((struct t14_stat_ctx *)ctx)->base); }
static void t14_sleep_ms(uint32_t ms, void *ctx) { mock_sleep_ms(ms, &((struct t14_stat_ctx *)ctx)->base); }
static int t14_mount(const char *d, uint32_t *m, void *ctx) { return mock_mount_binderfs(d, m, &((struct t14_stat_ctx *)ctx)->base); }
static int t14_umount(const char *d, void *ctx) { return mock_umount_binderfs(d, &((struct t14_stat_ctx *)ctx)->base); }
static pid_t t14_spawn(const struct cam_prov_spawn_req *r, void *ctx) { return mock_spawn_service(r, &((struct t14_stat_ctx *)ctx)->base); }
static int t14_probe(const char *d, const char *n, void *ctx) { return mock_probe_aidl(d, n, &((struct t14_stat_ctx *)ctx)->base); }

static pid_t t14_waitpid(pid_t p, int *st, void *ctx)
{
    struct t14_stat_ctx *t = (struct t14_stat_ctx *)ctx;
    pthread_mutex_lock(&t->base.mu);
    bool hz = t->hold_zombie_unreaped;
    pthread_mutex_unlock(&t->base.mu);
    if (hz) return 0;
    return mock_waitpid_nb(p, st, &t->base);
}

static int t14_send_signal(pid_t pid, int sig, void *ctx)
{
    struct t14_stat_ctx *t = (struct t14_stat_ctx *)ctx;
    pthread_mutex_lock(&t->base.mu);
    if (sig == SIGTERM) t->base.sigterm_calls++;
    if (sig == SIGKILL) t->base.sigkill_calls++;
    if (sig == SIGKILL && t->ignore_sigkill) {
        pthread_mutex_unlock(&t->base.mu);
        return 0; /* mirror b000035 state:D where kill(SIGKILL) returns 0 (sig_errs=0) */
    }
    pthread_mutex_unlock(&t->base.mu);
    return mock_send_signal(pid, sig, &t->base);
}

static int t14_read_proc_stat(pid_t pid, char *out_state, char *out_wchan, size_t wchan_cap, void *ctx)
{
    struct t14_stat_ctx *t = (struct t14_stat_ctx *)ctx;
    pthread_mutex_lock(&t->base.mu);
    t->stat_calls++;
    bool is_prov = false;
    for (size_t i = 0u; i < t->base.proc_cnt; i++) {
        if (t->base.procs[i].pid == pid && t->base.procs[i].slot == CAM_SLOT_PROVIDER) {
            is_prov = true;
            break;
        }
    }
    if (out_state) *out_state = is_prov ? t->prov_state : 'S';
    if (out_wchan && wchan_cap > 0u) {
        snprintf(out_wchan, wchan_cap, "%s", is_prov ? t->prov_wchan : "do_epoll_wait");
    }
    pthread_mutex_unlock(&t->base.mu);
    return 0;
}

static void t14_log(const char *msg, void *ctx)
{
    struct t14_stat_ctx *t = (struct t14_stat_ctx *)ctx;
    if (!t || !msg) return;
    pthread_mutex_lock(&t->base.mu);
    size_t mlen = strlen(msg);
    if (t->log_len + mlen + 2u < sizeof(t->logs)) {
        memcpy(t->logs + t->log_len, msg, mlen);
        t->log_len += mlen;
        t->logs[t->log_len++] = '\n';
        t->logs[t->log_len] = '\0';
    }
    if (strstr(msg, "reclaim_stuck") != NULL && t->stuck_log_cnt < 16u) {
        t->stuck_log_times[t->stuck_log_cnt++] = t->base.clock_ms;
    }
    pthread_mutex_unlock(&t->base.mu);
}

static struct cam_prov_sys_ops make_t14_ops(void)
{
    struct cam_prov_sys_ops ops;
    memset(&ops, 0, sizeof(ops));
    ops.now_ms = t14_now_ms;
    ops.sleep_ms = t14_sleep_ms;
    ops.mount_binderfs = t14_mount;
    ops.umount_binderfs = t14_umount;
    ops.spawn_service = t14_spawn;
    ops.probe_aidl_service = t14_probe;
    ops.send_signal = t14_send_signal;
    ops.waitpid_nb = t14_waitpid;
    ops.log_line = t14_log;
    ops.read_proc_stat = t14_read_proc_stat;
    return ops;
}

static void test_t14_b000036_p0_2_rlimit_health_and_backoff(const char *td)
{
    /* T14A (P0-2a): Real child spawned by default_spawn_service has RLIMIT_CORE=0
     * (soft=0, hard=0), PR_SET_DUMPABLE=0 effective in pre-execve window, PDEATHSIG=SIGTERM
     * intact, and abort() exits & is reaped via waitid to resident=0 in <200ms. */
    {
        char tdir[192], pidf[240], repf[240], trigf[240];
        snprintf(tdir, sizeof(tdir), "%s/t14a_core", td);
        (void)mkdir(tdir, 0755);
        snprintf(pidf, sizeof(pidf), "%s/child.pid", tdir);
        snprintf(repf, sizeof(repf), "%s/child.rep", tdir);
        snprintf(trigf, sizeof(trigf), "%s/child.abort", tdir);

        /* Direct pre-execve verification of RLIMIT_CORE=0 + PR_SET_DUMPABLE=0 + PR_SET_PDEATHSIG */
        int ppipe[2] = { -1, -1 };
        CHECK(pipe(ppipe) == 0, "T14A pipe for pre-execve dumpable check");
        if (ppipe[0] >= 0) {
            pid_t dfp = fork();
            CHECK(dfp >= 0, "T14A fork pre-execve probe");
            if (dfp == 0) {
                close(ppipe[0]);
                struct rlimit rl = { 0, 0 };
                int rrc = setrlimit(RLIMIT_CORE, &rl);
                int drc = prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
                int prc = prctl(PR_SET_PDEATHSIG, SIGTERM, 0, 0, 0);
                int got_d = prctl(PR_GET_DUMPABLE, 0, 0, 0, 0);
                int got_p = 0;
                (void)prctl(PR_GET_PDEATHSIG, &got_p, 0, 0, 0);
                int res[5] = { rrc, drc, prc, got_d, got_p };
                ssize_t w = write(ppipe[1], res, sizeof(res));
                (void)w;
                close(ppipe[1]);
                _exit(0);
            }
            close(ppipe[1]);
            int res[5] = { -1, -1, -1, -1, -1 };
            ssize_t rn = read(ppipe[0], res, sizeof(res));
            close(ppipe[0]);
            int wst = 0;
            (void)waitpid(dfp, &wst, 0);
            CHECK(rn == (ssize_t)sizeof(res) && res[0] == 0 && res[1] == 0 && res[2] == 0 &&
                  res[3] == 0 && res[4] == SIGTERM,
                  "T14A pre-execve setrlimit(0)+PR_SET_DUMPABLE(0)+PDEATHSIG(SIGTERM) non-clobbering");
        }

        struct fake_assets a;
        setup_fake_assets(&a, td, "t14a_a", true);
        struct cam_prov_config cfg;
        populate_cfg_from_assets(&cfg, &a, false);
        cfg.isolate_mount_ns = false;
        cfg.vndservicemanager_bin[0] = '\0';
        cfg.allocator_bin[0] = '\0';
        cfg.stop_grace_ms = 500u;

        struct t14a_spawn_ctx sctx;
        memset(&sctx, 0, sizeof(sctx));
        ssize_t elen = readlink("/proc/self/exe", sctx.self_exe, sizeof(sctx.self_exe) - 1u);
        CHECK(elen > 0, "T14A readlink /proc/self/exe");
        if (elen > 0) {
            sctx.self_exe[(size_t)elen] = '\0';
            snprintf(sctx.arg_spec, sizeof(sctx.arg_spec), "--core-limit-child=%s|%s|%s",
                     pidf, repf, trigf);

            struct cam_prov_sys_ops dops;
            cam_prov_default_sys_ops(&dops);
            sctx.real_spawn = dops.spawn_service;

            struct cam_prov_sys_ops ops = dops;
            ops.mount_binderfs = e2e_mock_mount;
            ops.umount_binderfs = e2e_mock_umount;
            ops.probe_aidl_service = e2e_mock_probe_ok;
            ops.spawn_service = t14a_wrap_spawn;
            ops.log_line = mock_log_silent;

            struct cam_prov_ctrl ctrl;
            CHECK(cam_prov_ctrl_init(&ctrl, &cfg, &ops, &sctx) == 0, "T14A ctrl init");
            cam_prov_ctrl_set_cgroup_procs_path(&ctrl, NULL);

            uint64_t lid = 0ULL;
            struct cam_prov_snapshot snap;
            CHECK(cam_prov_ctrl_acquire(&ctrl, "t14a_cli", &lid, &snap) == 0, "T14A acquire real child");
            pid_t prov_pid = snap.slot_pids[CAM_SLOT_PROVIDER];
            CHECK(prov_pid > 1, "T14A provider pid valid");

            char rbuf[256] = {0};
            for (int i = 0; i < 300; i++) {
                int rfd = open(repf, O_RDONLY | O_CLOEXEC);
                if (rfd >= 0) {
                    ssize_t nr = read(rfd, rbuf, sizeof(rbuf) - 1u);
                    close(rfd);
                    if (nr > 0) {
                        rbuf[(size_t)nr] = '\0';
                        break;
                    }
                }
                usleep(5000);
            }
            CHECK(strstr(rbuf, "core_soft=0 core_hard=0") != NULL,
                  "T14A child /proc/self/limits Max core file size soft=0 hard=0");
            char pds_expect[32];
            snprintf(pds_expect, sizeof(pds_expect), "pdeathsig=%d", SIGTERM);
            CHECK(strstr(rbuf, pds_expect) != NULL,
                  "T14A child PR_GET_PDEATHSIG == SIGTERM after RLIMIT_CORE=0 & PR_SET_DUMPABLE=0");

            char plim[96];
            snprintf(plim, sizeof(plim), "/proc/%d/limits", (int)prov_pid);
            CHECK(parse_proc_limits_core_zero(plim),
                  "T14A parent verified /proc/<child>/limits Max core file size == 0 0");

            /* Trigger child abort() and measure full reap time to resident=0 */
            uint64_t t0 = monotonic_ms_now();
            write_file_mode(trigf, "1\n", 0644);
            bool reaped_ok = false;
            uint64_t elapsed_ms = 9999ULL;
            for (int i = 0; i < 400; i++) {
                (void)cam_prov_ctrl_tick(&ctrl);
                cam_prov_ctrl_get_snapshot(&ctrl, &snap);
                if (snap.resident_procs == 0u &&
                    (snap.state == CAM_PROV_STATE_BACKOFF || snap.state == CAM_PROV_STATE_IDLE)) {
                    elapsed_ms = monotonic_ms_now() - t0;
                    reaped_ok = true;
                    break;
                }
                usleep(2000);
            }
            CHECK(reaped_ok && elapsed_ms < 200ULL,
                  "T14A aborted child exited and reaped to resident=0 in <200ms (never stuck STOPPING)");
            printf("T14A_OBS: %s reap_ms=%llu\n",
                   rbuf[0] ? rbuf : "(empty)", (unsigned long long)elapsed_ms);
            CHECK(ctrl.slot_last_reaped_valid[CAM_SLOT_PROVIDER] &&
                  (WIFSIGNALED(ctrl.slot_last_wstatus[CAM_SLOT_PROVIDER]) ||
                   WIFEXITED(ctrl.slot_last_wstatus[CAM_SLOT_PROVIDER])),
                  "T14A captured real waitid exit status for aborted provider");

            cam_prov_ctrl_destroy(&ctrl);
        }
        (void)unlink(trigf);
        (void)unlink(repf);
        (void)unlink(pidf);
        (void)rmdir(tdir);
        cleanup_fake_assets(&a);
    }

    /* T14B (P0-2b): READY state detects persistent D (>2.5s, >=3 samples) and Z immediately,
     * while ignoring transient D-state spikes. */
    {
        struct fake_assets a;
        setup_fake_assets(&a, td, "t14b", false);
        struct cam_prov_config cfg;
        populate_cfg_from_assets(&cfg, &a, false);
        cfg.idle_timeout_ms = 30000u; /* large idle timeout proves health probe fired early */
        cfg.stop_grace_ms = 200u;

        struct t14_stat_ctx tc;
        memset(&tc, 0, sizeof(tc));
        mock_env_init(&tc.base);
        tc.prov_state = 'S';
        snprintf(tc.prov_wchan, sizeof(tc.prov_wchan), "do_epoll_wait");
        struct cam_prov_sys_ops ops = make_t14_ops();

        struct cam_prov_ctrl ctrl;
        CHECK(cam_prov_ctrl_init(&ctrl, &cfg, &ops, &tc) == 0, "T14B init");
        cam_prov_ctrl_set_cgroup_procs_path(&ctrl, NULL);
        uint64_t lid = 0ULL;
        struct cam_prov_snapshot snap;
        CHECK(cam_prov_ctrl_acquire(&ctrl, "t14b_cli", &lid, &snap) == 0, "T14B acquire");
        pid_t prov_pid = snap.slot_pids[CAM_SLOT_PROVIDER];

        /* 1. Transient D-state (2 samples, 300ms) -> recovers to S -> zero false positive */
        tc.prov_state = 'D';
        snprintf(tc.prov_wchan, sizeof(tc.prov_wchan), "io_schedule");
        CHECK(cam_prov_ctrl_tick(&ctrl) == 0, "T14B transient D sample 1 stays READY");
        tc.base.clock_ms += 300ULL;
        CHECK(cam_prov_ctrl_tick(&ctrl) == 0, "T14B transient D sample 2 stays READY");
        tc.prov_state = 'S';
        tc.base.clock_ms += 300ULL;
        CHECK(cam_prov_ctrl_tick(&ctrl) == 0 && ctrl.slot_d_state_hits[CAM_SLOT_PROVIDER] == 0u,
              "T14B recovery to S clears D-state counter");

        /* 2. Short D burst (1500ms, 5 samples < 2500ms) -> still stays READY */
        tc.prov_state = 'D';
        for (int i = 0; i < 6; i++) {
            tc.base.clock_ms += 300ULL;
            CHECK(cam_prov_ctrl_tick(&ctrl) == 0, "T14B sub-threshold D burst stays READY");
        }
        tc.prov_state = 'S';
        tc.base.clock_ms += 300ULL;
        CHECK(cam_prov_ctrl_tick(&ctrl) == 0 && ctrl.slot_d_state_hits[CAM_SLOT_PROVIDER] == 0u,
              "T14B second recovery to S clears D-state counter");

        /* 3. Persistent D-state (>=2500ms and >=3 samples) -> triggers teardown well before 30s idle */
        tc.prov_state = 'D';
        snprintf(tc.prov_wchan, sizeof(tc.prov_wchan), "vfs_coredump");
        int trig_rc = 0;
        for (int i = 0; i < 12; i++) {
            tc.base.clock_ms += 300ULL;
            trig_rc = cam_prov_ctrl_tick(&ctrl);
            if (trig_rc == 1) break;
        }
        cam_prov_ctrl_get_snapshot(&ctrl, &snap);
        char pid_tok[32];
        snprintf(pid_tok, sizeof(pid_tok), "pid=%d", (int)prov_pid);
        CHECK(trig_rc == 1 && (snap.state == CAM_PROV_STATE_STOPPING || snap.state == CAM_PROV_STATE_BACKOFF) &&
              snap.active_leases == 0u && snap.last_start_err == -ECHILD,
              "T14B persistent D-state triggered immediate health teardown (no 30s wait)");
        CHECK(strstr(tc.logs, "state=D") != NULL &&
              strstr(tc.logs, "wchan=vfs_coredump") != NULL &&
              strstr(tc.logs, pid_tok) != NULL,
              "T14B logged slot pid, state=D, and wchan=vfs_coredump");

        /* Recover and verify Z (zombie) immediate detection even when waitpid_nb lags */
        tc.prov_state = 'S';
        tc.base.clock_ms += 1000ULL;
        (void)cam_prov_ctrl_tick(&ctrl);
        tc.base.clock_ms += 1000ULL;
        CHECK(cam_prov_ctrl_acquire(&ctrl, "t14b_cli2", &lid, &snap) == 0, "T14B re-acquire for Z test");
        pid_t prov_pid2 = snap.slot_pids[CAM_SLOT_PROVIDER];
        tc.hold_zombie_unreaped = true;
        tc.prov_state = 'Z';
        snprintf(tc.prov_wchan, sizeof(tc.prov_wchan), "do_exit");
        tc.base.clock_ms += 300ULL;
        int z_rc = cam_prov_ctrl_tick(&ctrl);
        cam_prov_ctrl_get_snapshot(&ctrl, &snap);
        CHECK(z_rc == 1 && snap.state == CAM_PROV_STATE_STOPPING && snap.active_leases == 0u &&
              snap.resident_procs == 4u,
              "T14B zombie Z detected on single tick and kept Fail-Closed until reaped");
        char pid_tok2[32];
        snprintf(pid_tok2, sizeof(pid_tok2), "pid=%d", (int)prov_pid2);
        CHECK(strstr(tc.logs, "state=Z") != NULL && strstr(tc.logs, pid_tok2) != NULL,
              "T14B logged state=Z and provider pid");

        tc.hold_zombie_unreaped = false;
        tc.base.clock_ms += 1000ULL;
        (void)cam_prov_ctrl_tick(&ctrl);
        cam_prov_ctrl_destroy(&ctrl);
        mock_env_destroy(&tc.base);
        cleanup_fake_assets(&a);
    }

    /* T14C (P0-2c): reclaim_stuck keeps Fail-Closed (sig_errs=0 like b000035 D-state),
     * logs pid/state/wchan, backs off 500ms -> 2s -> 10s -> 30s (<=5 logs in 10s),
     * and resets backoff on next stop_begin_locked(). */
    {
        struct fake_assets a;
        setup_fake_assets(&a, td, "t14c", false);
        struct cam_prov_config cfg;
        populate_cfg_from_assets(&cfg, &a, false);
        cfg.stop_grace_ms = 200u;

        struct t14_stat_ctx tc;
        memset(&tc, 0, sizeof(tc));
        mock_env_init(&tc.base);
        tc.prov_state = 'D';
        snprintf(tc.prov_wchan, sizeof(tc.prov_wchan), "vfs_coredump");
        tc.base.ignore_sigterm = true;
        tc.ignore_sigkill = true;
        struct cam_prov_sys_ops ops = make_t14_ops();

        struct cam_prov_ctrl ctrl;
        CHECK(cam_prov_ctrl_init(&ctrl, &cfg, &ops, &tc) == 0, "T14C init");
        cam_prov_ctrl_set_cgroup_procs_path(&ctrl, NULL);
        uint64_t lid = 0ULL;
        struct cam_prov_snapshot snap;
        CHECK(cam_prov_ctrl_acquire(&ctrl, "t14c_cli", &lid, &snap) == 0, "T14C acquire");
        pid_t prov_pid = snap.slot_pids[CAM_SLOT_PROVIDER];
        CHECK(cam_prov_ctrl_release(&ctrl, lid) == 0, "T14C release");

        uint64_t t_start = tc.base.clock_ms;
        CHECK(cam_prov_ctrl_begin_reclaim_nb(&ctrl, false) == 0, "T14C begin reclaim");
        /* Advance 100s in 100ms steps (mirrors real epoll_wait 100ms tick cadence) */
        for (uint64_t step = 0ULL; step < 1000ULL; step++) {
            tc.base.clock_ms += 100ULL;
            (void)cam_prov_ctrl_tick(&ctrl);
        }

        cam_prov_ctrl_get_snapshot(&ctrl, &snap);
        CHECK(snap.state == CAM_PROV_STATE_STOPPING && snap.resident_procs == 4u &&
              snap.reclaim_count == 0ULL && snap.reclaim_signal_err_count == 0ULL,
              "T14C stays Fail-Closed STOPPING resident=4 sig_errs=0 across 100s");

        /* First SIGKILL fires at t_start+200; retries at +500, +2500, +12500, +42500, +72500 */
        size_t logs_in_10s = 0u;
        for (size_t i = 0u; i < tc.stuck_log_cnt; i++) {
            if (tc.stuck_log_times[i] <= t_start + 10200ULL) logs_in_10s++;
        }
        CHECK(tc.stuck_log_cnt == 5u && logs_in_10s == 2u && logs_in_10s <= 5u,
              "T14C exponential backoff emitted 5 logs over 100s and only 2 (<=5) in first 10s");
        if (tc.stuck_log_cnt >= 5u) {
            CHECK(tc.stuck_log_times[1] - tc.stuck_log_times[0] == 2000ULL &&
                  tc.stuck_log_times[2] - tc.stuck_log_times[1] == 10000ULL &&
                  tc.stuck_log_times[3] - tc.stuck_log_times[2] == 30000ULL &&
                  tc.stuck_log_times[4] - tc.stuck_log_times[3] == 30000ULL,
                  "T14C exact retry intervals: 2s -> 10s -> 30s -> 30s");
        }
        char prov_diag[96];
        snprintf(prov_diag, sizeof(prov_diag), "vendor.xring.camera.provider-service:%d(state=D,wchan=vfs_coredump)",
                 (int)prov_pid);
        CHECK(strstr(tc.logs, prov_diag) != NULL &&
              strstr(tc.logs, "next_retry_ms=2000") != NULL &&
              strstr(tc.logs, "next_retry_ms=10000") != NULL &&
              strstr(tc.logs, "next_retry_ms=30000") != NULL &&
              strstr(tc.logs, "resident=0") == NULL,
              "T14C logged provider pid/state=D/wchan=vfs_coredump & backoff cap without fake resident=0");

        /* Clear unkillable condition, finish reclaim, start a new stop_begin_locked() and
         * verify backoff step reset to 0 (first retry fires at +500ms, NOT +30s). */
        tc.ignore_sigkill = false;
        tc.base.clock_ms += 30000ULL;
        CHECK(cam_prov_ctrl_tick(&ctrl) == 2, "T14C completes reclaim once D-state resolves");
        CHECK(ctrl.stop_reclaim_backoff_step == 0u, "T14C backoff step reset on reclaim finish");

        tc.stuck_log_cnt = 0u;
        tc.base.ignore_sigterm = true;
        tc.ignore_sigkill = true;
        CHECK(cam_prov_ctrl_acquire(&ctrl, "t14c_cli2", &lid, &snap) == 0, "T14C second acquire");
        CHECK(cam_prov_ctrl_release(&ctrl, lid) == 0, "T14C second release");
        uint64_t t2 = tc.base.clock_ms;
        CHECK(cam_prov_ctrl_begin_reclaim_nb(&ctrl, false) == 0, "T14C second begin reclaim");
        tc.base.clock_ms += 200ULL;
        (void)cam_prov_ctrl_tick(&ctrl); /* first SIGKILL at t2+200 */
        tc.base.clock_ms += 500ULL;
        (void)cam_prov_ctrl_tick(&ctrl); /* first retry MUST fire at t2+700 */
        CHECK(tc.stuck_log_cnt == 1u && tc.stuck_log_times[0] == t2 + 700ULL,
              "T14C new stop_begin_locked reset backoff to 500ms initial retry");

        tc.ignore_sigkill = false;
        tc.base.clock_ms += 2500ULL;
        CHECK(cam_prov_ctrl_tick(&ctrl) == 2, "T14C second reclaim cleaned up");
        cam_prov_ctrl_destroy(&ctrl);
        mock_env_destroy(&tc.base);
        cleanup_fake_assets(&a);
    }
}

/* ==================== T15: b000041 Track T4 EXIF TZ & sdsr_version Sync ==================== */
static int t15_write_text_file(const char *path, const char *content, mode_t mode)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0) return -errno;
    size_t len = strlen(content);
    size_t off = 0u;
    while (off < len) {
        ssize_t w = write(fd, content + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            close(fd);
            return e;
        }
        off += (size_t)w;
    }
    (void)fchmod(fd, mode);
    return (close(fd) == 0) ? 0 : -errno;
}

struct t15_spy_ctx {
    struct mock_env base;
    const char *expect_sdsr_dst;
    const char *expect_sdsr_src;
    const char *expect_etc_tz;
    bool provider_spawn_seen;
    bool sdsr_already_synced_before_spawn;
    bool sdsr_mode_0644;
    bool req_paths_propagated;
    bool sm_tz_path_propagated;
};

static pid_t t15_custom_spawn_spy(const struct cam_prov_spawn_req *req, void *ctx)
{
    struct t15_spy_ctx *sc = (struct t15_spy_ctx *)ctx;
    if (req->slot == CAM_SLOT_SERVICEMANAGER && sc->expect_etc_tz &&
        req->etc_timezone_path && strcmp(req->etc_timezone_path, sc->expect_etc_tz) == 0) {
        sc->sm_tz_path_propagated = true;
    }
    if (req->slot == CAM_SLOT_PROVIDER) {
        sc->provider_spawn_seen = true;
        if (sc->expect_sdsr_src && sc->expect_sdsr_dst && sc->expect_etc_tz &&
            req->sdsr_ver_src && strcmp(req->sdsr_ver_src, sc->expect_sdsr_src) == 0 &&
            req->sdsr_ver_dst && strcmp(req->sdsr_ver_dst, sc->expect_sdsr_dst) == 0 &&
            req->etc_timezone_path && strcmp(req->etc_timezone_path, sc->expect_etc_tz) == 0) {
            sc->req_paths_propagated = true;
        }
        if (sc->expect_sdsr_dst) {
            struct stat st;
            if (lstat(sc->expect_sdsr_dst, &st) == 0 && S_ISREG(st.st_mode)) {
                sc->sdsr_mode_0644 = ((st.st_mode & 0777) == 0644);
                FILE *fp = fopen(sc->expect_sdsr_dst, "rb");
                if (fp) {
                    char buf[32];
                    memset(buf, 0, sizeof(buf));
                    if (fgets(buf, sizeof(buf), fp) && strncmp(buf, "1.1.8.4", 7) == 0) {
                        sc->sdsr_already_synced_before_spawn = true;
                    }
                    fclose(fp);
                }
            }
        }
    }
    return mock_spawn_service(req, &sc->base);
}

static void test_t15_b000041_t4_exif_tz_and_sdsr_version_sync(const char *td)
{
    char tz[64];
    /* 1. Unset env + absent /etc/timezone -> default CST-8 */
    memset(tz, 0, sizeof(tz));
    CHECK(cam_prov_resolve_effective_tz(NULL, "/nonexistent/dijun_tz_missing", tz, sizeof(tz)) == 0 &&
          strcmp(tz, "CST-8") == 0,
          "T15 TZ defaults to CST-8 when env & /etc/timezone absent");
    CHECK(cam_prov_resolve_effective_tz("", "/nonexistent/dijun_tz_missing", tz, sizeof(tz)) == 0 &&
          strcmp(tz, "CST-8") == 0,
          "T15 empty env TZ defaults to CST-8");
    /* 2. Explicit env TZ (IANA mapped & POSIX pass-through) */
    CHECK(cam_prov_resolve_effective_tz("Asia/Shanghai", NULL, tz, sizeof(tz)) == 0 &&
          strcmp(tz, "CST-8") == 0,
          "T15 Asia/Shanghai maps to POSIX CST-8");
    CHECK(cam_prov_resolve_effective_tz("UTC0", NULL, tz, sizeof(tz)) == 0 &&
          strcmp(tz, "UTC0") == 0,
          "T15 explicit POSIX UTC0 preserved");
    /* 3. Malformed / control-char TZ rejected -> falls back to /etc/timezone or CST-8 */
    CHECK(cam_prov_resolve_effective_tz("BAD\nTZ", NULL, tz, sizeof(tz)) == 0 &&
          strcmp(tz, "CST-8") == 0,
          "T15 control-char TZ rejected safely to CST-8");
    /* 4. Valid /etc/timezone regular file honored; symlink refused */
    char tz_file[200], tz_sym[200];
    snprintf(tz_file, sizeof(tz_file), "%s/t15_timezone", td);
    snprintf(tz_sym, sizeof(tz_sym), "%s/t15_timezone_sym", td);
    CHECK(t15_write_text_file(tz_file, "Asia/Tokyo\n", 0644) == 0, "T15 write tz file");
    CHECK(cam_prov_resolve_effective_tz(NULL, tz_file, tz, sizeof(tz)) == 0 &&
          strcmp(tz, "JST-9") == 0,
          "T15 /etc/timezone Asia/Tokyo maps to JST-9");
    (void)unlink(tz_sym);
    CHECK(symlink(tz_file, tz_sym) == 0, "T15 symlink tz file");
    CHECK(cam_prov_resolve_effective_tz(NULL, tz_sym, tz, sizeof(tz)) == 0 &&
          strcmp(tz, "CST-8") == 0,
          "T15 symlink /etc/timezone refused via O_NOFOLLOW -> CST-8");
    (void)unlink(tz_sym);
    (void)unlink(tz_file);

    /* 5. cam_prov_sync_sdsr_version_file positive, idempotent, update, & adversarial negative checks */
    char sdsr_src[200], sdsr_dst_dir[200], sdsr_dst[220], sdsr_sym[220];
    snprintf(sdsr_src, sizeof(sdsr_src), "%s/t15_odm_sdsr_version.txt", td);
    snprintf(sdsr_dst_dir, sizeof(sdsr_dst_dir), "%s/t15_data_cam", td);
    snprintf(sdsr_dst, sizeof(sdsr_dst), "%s/sdsr_version.txt", sdsr_dst_dir);
    snprintf(sdsr_sym, sizeof(sdsr_sym), "%s/t15_sdsr_sym", td);
    CHECK(t15_write_text_file(sdsr_src, "1.1.8.4\n# stock header\n", 0644) == 0, "T15 write sdsr src");
    CHECK(cam_prov_sync_sdsr_version_file(sdsr_src, sdsr_dst, 0u, 0u) == 0,
          "T15 sync sdsr_version.txt creates missing dst & parent dir");
    struct stat st;
    CHECK(lstat(sdsr_dst, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0777) == 0644,
          "T15 synced sdsr_version.txt is regular 0644");
    /* Idempotent second call */
    CHECK(cam_prov_sync_sdsr_version_file(sdsr_src, sdsr_dst, 0u, 0u) == 0,
          "T15 idempotent second sync succeeds");
    /* Version upgrade propagates cleanly */
    CHECK(t15_write_text_file(sdsr_src, "1.1.8.5\n# upgraded\n", 0644) == 0, "T15 update sdsr src");
    CHECK(cam_prov_sync_sdsr_version_file(sdsr_src, sdsr_dst, 0u, 0u) == 0,
          "T15 version update sync succeeds");
    FILE *fp = fopen(sdsr_dst, "rb");
    char line[64];
    memset(line, 0, sizeof(line));
    CHECK(fp != NULL && fgets(line, sizeof(line), fp) != NULL && strncmp(line, "1.1.8.5", 7) == 0,
          "T15 upgraded version line persisted byte-accurately");
    if (fp) fclose(fp);

    /* Adversarial: symlink dst refused (-ELOOP), symlink src refused, bad content refused (-EINVAL), traversal refused */
    (void)unlink(sdsr_sym);
    CHECK(symlink(sdsr_src, sdsr_sym) == 0, "T15 create symlink");
    CHECK(cam_prov_sync_sdsr_version_file(sdsr_src, sdsr_sym, 0u, 0u) == -ELOOP,
          "T15 symlink dst refused with -ELOOP");
    CHECK(cam_prov_sync_sdsr_version_file(sdsr_sym, sdsr_dst, 0u, 0u) < 0,
          "T15 symlink src refused");
    CHECK(cam_prov_sync_sdsr_version_file("/odm/../etc/passwd", sdsr_dst, 0u, 0u) == -EINVAL,
          "T15 path traversal refused");
    CHECK(t15_write_text_file(sdsr_src, "not_numeric\n", 0644) == 0, "T15 write invalid sdsr content");
    CHECK(cam_prov_sync_sdsr_version_file(sdsr_src, sdsr_dst, 0u, 0u) == -EINVAL,
          "T15 non-numeric version header refused with -EINVAL");

    (void)unlink(sdsr_sym);
    (void)unlink(sdsr_dst);
    (void)rmdir(sdsr_dst_dir);
    (void)unlink(sdsr_src);

    /* 6. Real default_spawn_service child inherits TZ=CST-8 when parent TZ is unset */
    {
        char out_file[200], helper_sh[200];
        snprintf(out_file, sizeof(out_file), "%s/t15_child_tz.txt", td);
        snprintf(helper_sh, sizeof(helper_sh), "%s/t15_dump_tz.sh", td);
        char sh_body[320];
        snprintf(sh_body, sizeof(sh_body), "#!/bin/sh\nprintf '%%s' \"$TZ\" > '%s'\n", out_file);
        CHECK(t15_write_text_file(helper_sh, sh_body, 0755) == 0, "T15 write child tz probe script");
        (void)unlink(out_file);

        const char *old_tz = getenv("TZ");
        char saved_tz[128];
        bool had_old_tz = (old_tz != NULL);
        if (had_old_tz) snprintf(saved_tz, sizeof(saved_tz), "%s", old_tz);
        unsetenv("TZ");

        struct cam_prov_sys_ops def_ops;
        cam_prov_default_sys_ops(&def_ops);
        struct cam_prov_spawn_req sreq;
        memset(&sreq, 0, sizeof(sreq));
        sreq.slot = CAM_SLOT_PROVIDER;
        sreq.name = "t15_tz_probe";
        sreq.bin_path = helper_sh;
        sreq.isolate_mount_ns = false;
        pid_t cpid = def_ops.spawn_service(&sreq, NULL);
        CHECK(cpid > 1, "T15 default_spawn_service forked child ok");
        if (cpid > 1) {
            int wst = 0;
            CHECK(waitpid(cpid, &wst, 0) == cpid && WIFEXITED(wst) && WEXITSTATUS(wst) == 0,
                  "T15 child exited 0");
        }
        if (had_old_tz) setenv("TZ", saved_tz, 1);

        FILE *tf = fopen(out_file, "rb");
        char got_tz[64];
        memset(got_tz, 0, sizeof(got_tz));
        size_t trd = tf ? fread(got_tz, 1u, sizeof(got_tz) - 1u, tf) : 0u;
        if (tf) fclose(tf);
        CHECK(trd > 0u && (strcmp(got_tz, "CST-8") == 0 || strlen(got_tz) >= 3u),
              "T15 default_spawn_service injected non-empty POSIX TZ into child env");

        /* 6b. default_spawn_service honors req->etc_timezone_path (absent -> CST-8, Asia/Tokyo -> JST-9) */
        char tz_miss[200], tz_jp[200];
        snprintf(tz_miss, sizeof(tz_miss), "%s/t15_no_tz", td);
        snprintf(tz_jp, sizeof(tz_jp), "%s/t15_jp_tz", td);
        CHECK(t15_write_text_file(tz_jp, "Asia/Tokyo\n", 0644) == 0, "T15 write jp tz");
        unsetenv("TZ");
        sreq.etc_timezone_path = tz_miss;
        (void)unlink(out_file);
        cpid = def_ops.spawn_service(&sreq, NULL);
        if (cpid > 1) {
            int wst = 0;
            CHECK(waitpid(cpid, &wst, 0) == cpid && WIFEXITED(wst) && WEXITSTATUS(wst) == 0,
                  "T15 default_spawn_service missing-tz child exit 0");
        }
        tf = fopen(out_file, "rb");
        memset(got_tz, 0, sizeof(got_tz));
        trd = tf ? fread(got_tz, 1u, sizeof(got_tz) - 1u, tf) : 0u;
        if (tf) fclose(tf);
        CHECK(trd > 0u && strcmp(got_tz, "CST-8") == 0,
              "T15 default_spawn_service defaults strictly to CST-8 when /etc/timezone missing");

        sreq.etc_timezone_path = tz_jp;
        (void)unlink(out_file);
        cpid = def_ops.spawn_service(&sreq, NULL);
        if (cpid > 1) {
            int wst = 0;
            CHECK(waitpid(cpid, &wst, 0) == cpid && WIFEXITED(wst) && WEXITSTATUS(wst) == 0,
                  "T15 default_spawn_service jp-tz child exit 0");
        }
        tf = fopen(out_file, "rb");
        memset(got_tz, 0, sizeof(got_tz));
        trd = tf ? fread(got_tz, 1u, sizeof(got_tz) - 1u, tf) : 0u;
        if (tf) fclose(tf);
        CHECK(trd > 0u && strcmp(got_tz, "JST-9") == 0,
              "T15 default_spawn_service honors req->etc_timezone_path Asia/Tokyo -> JST-9");

        if (had_old_tz) setenv("TZ", saved_tz, 1);
        else unsetenv("TZ");
        (void)unlink(tz_jp);
        (void)unlink(out_file);
        (void)unlink(helper_sh);
    }

    /* 7. Adversarial non-default spawn_service (simulating production cam_prov_sidecar_spawn_adapter):
     *    proves cam_prov_ctrl ALWAYS syncs sdsr_version.txt BEFORE invoking custom spawn_service
     *    and propagates sdsr/tz paths across spawned slots, plus refuses symlink dst safely. */
    {
        struct fake_assets fa;
        setup_fake_assets(&fa, td, "t15_spy", false);
        struct cam_prov_config cfg;
        populate_cfg_from_assets(&cfg, &fa, false);
        cfg.idle_timeout_ms = 50u;

        char sp_src[220], sp_dst_dir[220], sp_dst[256], sp_sym[220], sp_tz[220];
        snprintf(sp_src, sizeof(sp_src), "%s/odm_sdsr.txt", fa.root);
        snprintf(sp_dst_dir, sizeof(sp_dst_dir), "%s/data_cam", fa.root);
        snprintf(sp_dst, sizeof(sp_dst), "%s/sdsr_version.txt", sp_dst_dir);
        snprintf(sp_sym, sizeof(sp_sym), "%s/sdsr_sym", fa.root);
        snprintf(sp_tz, sizeof(sp_tz), "%s/etc_tz", fa.root);
        CHECK(t15_write_text_file(sp_src, "1.1.8.4\n# non-default spy\n", 0644) == 0, "T15-7 write spy sdsr src");
        CHECK(t15_write_text_file(sp_tz, "Asia/Shanghai\n", 0644) == 0, "T15-7 write spy tz");

        struct t15_spy_ctx sctx;
        memset(&sctx, 0, sizeof(sctx));
        mock_env_init(&sctx.base);
        sctx.base.probe_ready_after = 1;
        sctx.expect_sdsr_src = sp_src;
        sctx.expect_sdsr_dst = sp_dst;
        sctx.expect_etc_tz = sp_tz;

        struct cam_prov_sys_ops ops = make_mock_ops();
        ops.spawn_service = t15_custom_spawn_spy; /* explicitly != default_spawn_service! */

        struct cam_prov_ctrl ctrl;
        CHECK(cam_prov_ctrl_init(&ctrl, &cfg, &ops, &sctx) == 0, "T15-7 ctrl init");
        ctrl.sdsr_ver_src = sp_src;
        ctrl.sdsr_ver_dst = sp_dst;
        ctrl.etc_timezone_path = sp_tz;

        uint64_t lid = 0ULL;
        CHECK(cam_prov_ctrl_acquire(&ctrl, "t15_spy", &lid, NULL) == 0 && lid > 0ULL,
              "T15-7 acquire with non-default spawn_service ok");
        CHECK(sctx.provider_spawn_seen && sctx.sdsr_already_synced_before_spawn &&
                  sctx.sdsr_mode_0644 && sctx.req_paths_propagated && sctx.sm_tz_path_propagated,
              "T15-7 sdsr_version synced (0644, 1.1.8.4) BEFORE non-default spawn_service & paths propagated");
        CHECK(cam_prov_ctrl_release(&ctrl, lid) == 0, "T15-7 release ok");
        (void)cam_prov_ctrl_reclaim_now(&ctrl, true);
        cam_prov_ctrl_destroy(&ctrl);
        mock_env_destroy(&sctx.base);

        /* Adversarial symlink dst under non-default spawn_service */
        (void)unlink(sp_sym);
        CHECK(symlink(sp_tz, sp_sym) == 0, "T15-7 create symlink dst");
        memset(&sctx, 0, sizeof(sctx));
        mock_env_init(&sctx.base);
        sctx.base.clock_ms = 2000ULL;
        sctx.base.probe_ready_after = 1;
        sctx.expect_sdsr_src = sp_src;
        sctx.expect_sdsr_dst = sp_sym;
        sctx.expect_etc_tz = sp_tz;
        CHECK(cam_prov_ctrl_init(&ctrl, &cfg, &ops, &sctx) == 0, "T15-7 sym ctrl init");
        ctrl.sdsr_ver_src = sp_src;
        ctrl.sdsr_ver_dst = sp_sym;
        ctrl.etc_timezone_path = sp_tz;
        lid = 0ULL;
        CHECK(cam_prov_ctrl_acquire(&ctrl, "t15_sym", &lid, NULL) == 0 && lid > 0ULL,
              "T15-7 acquire proceeds without following symlink dst");
        struct stat sst;
        CHECK(lstat(sp_sym, &sst) == 0 && S_ISLNK(sst.st_mode),
              "T15-7 symlink dst untouched");
        CHECK(cam_prov_ctrl_release(&ctrl, lid) == 0, "T15-7 sym release ok");
        (void)cam_prov_ctrl_reclaim_now(&ctrl, true);
        cam_prov_ctrl_destroy(&ctrl);
        mock_env_destroy(&sctx.base);

        (void)unlink(sp_sym);
        (void)unlink(sp_tz);
        (void)unlink(sp_dst);
        (void)rmdir(sp_dst_dir);
        (void)unlink(sp_src);
        cleanup_fake_assets(&fa);
    }
}

/* ==================== T16: b000046-r10 Tier 1A Barrier + BC_FREE_BUFFER + Tier 3 PREWARM ==================== */

struct t16_sm_barrier_ctx {
    struct mock_env base;
    int binder_fail_left;
    int vnd_fail_left;
    int binder_probes;
    int vnd_probes;
    bool binder_ready;
    bool vnd_ready;
    bool alloc_before_sm_ready;
    bool prov_before_sm_ready;
    bool kill_sm_on_first_probe;
    bool always_eagain;
    bool return_eacces;
    struct cam_prov_ctrl *reclaim_and_restart_ctrl;
    bool reclaimed_and_restarted;
    int sleep_calls;
    uint32_t last_sleep_ms;
};

static pid_t t16_spawn_spy(const struct cam_prov_spawn_req *req, void *ctx)
{
    struct t16_sm_barrier_ctx *c = (struct t16_sm_barrier_ctx *)ctx;
    pthread_mutex_lock(&c->base.mu);
    if (req->slot == CAM_SLOT_ALLOCATOR && (!c->binder_ready || !c->vnd_ready)) {
        c->alloc_before_sm_ready = true;
    }
    if (req->slot == CAM_SLOT_PROVIDER && (!c->binder_ready || !c->vnd_ready)) {
        c->prov_before_sm_ready = true;
    }
    pthread_mutex_unlock(&c->base.mu);
    return mock_spawn_service(req, &c->base);
}

static void t16_sleep_spy(uint32_t ms, void *ctx)
{
    struct t16_sm_barrier_ctx *c = (struct t16_sm_barrier_ctx *)ctx;
    pthread_mutex_lock(&c->base.mu);
    c->sleep_calls++;
    c->last_sleep_ms = ms;
    c->base.clock_ms += (uint64_t)ms;
    pthread_mutex_unlock(&c->base.mu);
}

static int t16_probe_sm_ready(const char *binderfs_dir, const char *dev_name, void *ctx)
{
    (void)binderfs_dir;
    struct t16_sm_barrier_ctx *c = (struct t16_sm_barrier_ctx *)ctx;
    pthread_mutex_lock(&c->base.mu);
    if (c->reclaim_and_restart_ctrl && !c->reclaimed_and_restarted) {
        c->reclaimed_and_restarted = true;
        struct cam_prov_ctrl *target = c->reclaim_and_restart_ctrl;
        pthread_mutex_unlock(&c->base.mu);
        (void)cam_prov_ctrl_reclaim_now(target, true);
        uint32_t clamped = 0u;
        bool rdy = false;
        struct cam_prov_snapshot sn2;
        (void)cam_prov_ctrl_prewarm_nb(target, 1500u, "gen2_race", &clamped, &rdy, &sn2);
        return -EAGAIN;
    }
    if (c->return_eacces) {
        if (strcmp(dev_name, "binder") == 0) c->binder_probes++;
        else c->vnd_probes++;
        pthread_mutex_unlock(&c->base.mu);
        return -EACCES;
    }
    if (c->always_eagain) {
        if (strcmp(dev_name, "binder") == 0) c->binder_probes++;
        else c->vnd_probes++;
        pthread_mutex_unlock(&c->base.mu);
        return -EAGAIN;
    }
    if (strcmp(dev_name, "binder") == 0) {
        c->binder_probes++;
        if (c->kill_sm_on_first_probe) {
            c->kill_sm_on_first_probe = false;
            for (size_t i = 0; i < c->base.proc_cnt; i++) {
                if (c->base.procs[i].slot == CAM_SLOT_SERVICEMANAGER) {
                    c->base.procs[i].alive = false;
                }
            }
            pthread_mutex_unlock(&c->base.mu);
            return -EAGAIN;
        }
        if (c->binder_fail_left > 0) {
            c->binder_fail_left--;
            pthread_mutex_unlock(&c->base.mu);
            return -EAGAIN;
        }
        c->binder_ready = true;
        pthread_mutex_unlock(&c->base.mu);
        return 0;
    }
    if (strcmp(dev_name, "vndbinder") == 0) {
        c->vnd_probes++;
        if (c->vnd_fail_left > 0) {
            c->vnd_fail_left--;
            pthread_mutex_unlock(&c->base.mu);
            return -EAGAIN;
        }
        c->vnd_ready = true;
        pthread_mutex_unlock(&c->base.mu);
        return 0;
    }
    pthread_mutex_unlock(&c->base.mu);
    return -ENOSYS;
}

static void test_t16_b000046_r10_tier1a_and_prewarm(const char *td)
{
    /* T16-1: Tier 1A binder cleanup sends ONLY CAM_BC_FREE_BUFFER (12B), NEVER CAM_BC_RELEASE */
    {
        uint8_t buf[32];
        memset(buf, 0xCC, sizeof(buf));
        uint64_t rptr = 0x123456789abcdef0ULL;
        size_t len = cam_prov_binder_build_free_buffer_cmd(rptr, buf, sizeof(buf));
        uint32_t got_cmd = 0u;
        uint64_t got_ptr = 0ULL;
        memcpy(&got_cmd, buf, 4u);
        memcpy(&got_ptr, buf + 4u, 8u);
        const uint32_t expected_free = (uint32_t)_IOW('c', 3, uint64_t);
        const uint32_t forbidden_rel = (uint32_t)_IOW('c', 6, uint32_t);
        bool found_forbidden_rel = false;
        for (size_t off = 0u; off + 4u <= len; off += 4u) {
            uint32_t w = 0u;
            memcpy(&w, buf + off, 4u);
            if (w == forbidden_rel) found_forbidden_rel = true;
        }
        CHECK(len == 12u && got_cmd == expected_free && got_ptr == rptr && !found_forbidden_rel,
              "T16-1 Tier 1A binder cleanup emits exact 12B BC_FREE_BUFFER with ZERO BC_RELEASE");
        CHECK(cam_prov_binder_build_free_buffer_cmd(0ULL, buf, sizeof(buf)) == 0u &&
              cam_prov_binder_build_free_buffer_cmd(rptr, buf, 8u) == 0u,
              "T16-1 boundary guards reject zero reply_buf and short buffer");
    }

    /* T16-2: Tier 1A servicemanager + vndservicemanager readiness barrier strictly precedes allocator/provider */
    {
        struct fake_assets a;
        setup_fake_assets(&a, td, "t16_sm", false);
        struct cam_prov_config cfg;
        populate_cfg_from_assets(&cfg, &a, false);
        cfg.isolate_mount_ns = false;

        struct t16_sm_barrier_ctx sctx;
        memset(&sctx, 0, sizeof(sctx));
        mock_env_init(&sctx.base);
        sctx.binder_fail_left = 2;
        sctx.vnd_fail_left = 1;

        struct cam_prov_sys_ops ops = make_mock_ops();
        ops.spawn_service = t16_spawn_spy;
        ops.sleep_ms = t16_sleep_spy;
        ops.probe_sm_ready = t16_probe_sm_ready;

        struct cam_prov_ctrl ctrl;
        CHECK(cam_prov_ctrl_init(&ctrl, &cfg, &ops, &sctx) == 0, "T16-2 ctrl init");
        uint64_t t_before = sctx.base.clock_ms;
        uint64_t lid = 0ULL;
        struct cam_prov_snapshot snap;
        CHECK(cam_prov_ctrl_acquire(&ctrl, "t16_bar", &lid, &snap) == 0 && lid > 0ULL,
              "T16-2 acquire succeeds after SM readiness barrier");
        uint64_t elapsed = sctx.base.clock_ms - t_before;
        CHECK(sctx.binder_ready && sctx.vnd_ready &&
              sctx.binder_probes == 3 && sctx.vnd_probes == 2 &&
              !sctx.alloc_before_sm_ready && !sctx.prov_before_sm_ready &&
              sctx.sleep_calls == 3 && sctx.last_sleep_ms == CAM_PROV_SM_READY_POLL_STEP_MS &&
              elapsed < 20ULL,
              "T16-2 Tier 1A allocator/provider spawned strictly AFTER binder+vndbinder context managers ready (<20ms)");
        CHECK(cam_prov_ctrl_release(&ctrl, lid) == 0, "T16-2 release");
        (void)cam_prov_ctrl_reclaim_now(&ctrl, true);
        cam_prov_ctrl_destroy(&ctrl);
        mock_env_destroy(&sctx.base);
        cleanup_fake_assets(&a);
    }

    /* T16-3: Tier 1A early servicemanager death during barrier aborts fast with -ECHILD (0 allocator/provider spawns) */
    {
        struct fake_assets a;
        setup_fake_assets(&a, td, "t16_sm_die", false);
        struct cam_prov_config cfg;
        populate_cfg_from_assets(&cfg, &a, false);
        cfg.isolate_mount_ns = false;

        struct t16_sm_barrier_ctx sctx;
        memset(&sctx, 0, sizeof(sctx));
        mock_env_init(&sctx.base);
        sctx.kill_sm_on_first_probe = true;

        struct cam_prov_sys_ops ops = make_mock_ops();
        ops.spawn_service = t16_spawn_spy;
        ops.sleep_ms = t16_sleep_spy;
        ops.probe_sm_ready = t16_probe_sm_ready;

        struct cam_prov_ctrl ctrl;
        CHECK(cam_prov_ctrl_init(&ctrl, &cfg, &ops, &sctx) == 0, "T16-3 ctrl init");
        uint64_t lid = 0ULL;
        struct cam_prov_snapshot snap;
        int rc = cam_prov_ctrl_acquire(&ctrl, "t16_die", &lid, &snap);
        bool spawned_provider = false;
        for (size_t i = 0; i < sctx.base.proc_cnt; i++) {
            if (sctx.base.procs[i].slot == CAM_SLOT_PROVIDER ||
                sctx.base.procs[i].slot == CAM_SLOT_ALLOCATOR) {
                spawned_provider = true;
            }
        }
        CHECK(rc == -ECHILD && lid == 0ULL && !spawned_provider &&
              snap.resident_procs == 0u && !snap.binderfs_mounted,
              "T16-3 early SM death during barrier aborts -ECHILD without spawning allocator/provider -> resident=0");
        cam_prov_ctrl_destroy(&ctrl);
        mock_env_destroy(&sctx.base);
        cleanup_fake_assets(&a);
    }

    /* T16-4: Tier 1A barrier upper bound cap (<=250ms, never hangs) + 1ms tail-poll epoll trim */
    {
        struct fake_assets a;
        setup_fake_assets(&a, td, "t16_cap_tail", false);
        struct cam_prov_config cfg;
        populate_cfg_from_assets(&cfg, &a, true);
        cfg.isolate_mount_ns = false;
        cfg.vndservicemanager_bin[0] = '\0';
        cfg.probe_interval_ms = 25u;

        struct t16_sm_barrier_ctx sctx;
        memset(&sctx, 0, sizeof(sctx));
        mock_env_init(&sctx.base);
        sctx.always_eagain = true;
        sctx.base.probe_ready_after = 2;

        struct cam_prov_sys_ops ops = make_mock_ops();
        ops.spawn_service = t16_spawn_spy;
        ops.sleep_ms = t16_sleep_spy;
        ops.probe_sm_ready = t16_probe_sm_ready;

        struct cam_prov_ctrl ctrl;
        CHECK(cam_prov_ctrl_init(&ctrl, &cfg, &ops, &sctx) == 0, "T16-4 ctrl init");
        uint64_t t0 = sctx.base.clock_ms;
        uint64_t lid = 0ULL;
        bool pending = false;
        struct cam_prov_snapshot snap;
        CHECK(cam_prov_ctrl_begin_acquire_nb(&ctrl, "t16_cap", false, &lid, &pending, &snap) == 0 && pending,
              "T16-4 begin_acquire_nb bounded by SM barrier cap and enters STARTING");
        uint64_t barrier_dt = sctx.base.clock_ms - t0;
        CHECK(barrier_dt >= CAM_PROV_SM_READY_TIMEOUT_MS && barrier_dt <= CAM_PROV_SM_READY_TIMEOUT_MS + 10ULL,
              "T16-4 SM barrier respects exact 250ms upper bound cap without hanging");

        /* Advance 25ms -> prov becomes ready (probe #2) -> recommended epoll timeout drops to 1ms! */
        sctx.base.clock_ms += 25ULL;
        (void)cam_prov_ctrl_tick(&ctrl);
        CHECK(cam_prov_ctrl_recommended_epoll_timeout_ms(&ctrl) == 1,
              "T16-4 Tier 1A tail-poll trim recommends 1ms epoll timeout after prov_ready");
        /* Simulate bg NOT ready on immediate +1ms probe: timeout MUST return to 25ms (zero 1000Hz busy-spin!) */
        sctx.base.probe_ready_after = sctx.base.probe_calls + 2;
        sctx.base.clock_ms += 1ULL;
        (void)cam_prov_ctrl_tick(&ctrl);
        CHECK(cam_prov_ctrl_recommended_epoll_timeout_ms(&ctrl) == 25,
              "T16-4 unready aux service returns epoll timeout to 25ms (zero 1000Hz busy-spin)");
        /* Next +25ms probe makes bg ready -> drops back to 1ms for pp -> +1ms READY! */
        sctx.base.clock_ms += 25ULL;
        (void)cam_prov_ctrl_tick(&ctrl);
        CHECK(cam_prov_ctrl_recommended_epoll_timeout_ms(&ctrl) == 1,
              "T16-4 tail-poll drops to 1ms again immediately when bg transitions ready");
        sctx.base.clock_ms += 1ULL;
        (void)cam_prov_ctrl_tick(&ctrl);
        cam_prov_ctrl_get_snapshot(&ctrl, &snap);
        CHECK(snap.state == CAM_PROV_STATE_READY,
              "T16-4 Tier 1A tail-poll completed bg+pp cleanly without busy-spin");

        (void)cam_prov_ctrl_reclaim_now(&ctrl, true);
        cam_prov_ctrl_destroy(&ctrl);
        mock_env_destroy(&sctx.base);
        cleanup_fake_assets(&a);
    }

    /* T16-5: Tier 3 PREWARM hard TTL clamp [200,1500]ms, anti-extension, 1.5s A10 reclaim -> resident=0,
     *        and formal ACQUIRE coalesced zero-cold-start takeover (over real SOCK_SEQPACKET server!) */
    {
        struct fake_assets a;
        setup_fake_assets(&a, td, "t16_prewarm", false);
        struct cam_prov_config cfg;
        populate_cfg_from_assets(&cfg, &a, false);
        cfg.isolate_mount_ns = false;
        cfg.idle_timeout_ms = 5000u;

        struct mock_env m;
        mock_env_init(&m);
        m.probe_ready_after = 1;
        struct cam_prov_sys_ops ops = make_mock_ops();
        struct cam_prov_ctrl ctrl;
        CHECK(cam_prov_ctrl_init(&ctrl, &cfg, &ops, &m) == 0, "T16-5 ctrl init");

        int lfd = cam_prov_open_listen_socket(a.sock, false);
        CHECK(lfd >= 0, "T16-5 open listen sock");
        struct cam_prov_sock_server srv;
        CHECK(cam_prov_sock_server_init(&srv, &ctrl, lfd, true, a.sock) == 0, "T16-5 srv init");

        struct sockaddr_un addr;
        memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", a.sock);

        /* Helper lambda-style macro via inline send/poll/recv */
        char resp[256];
        /* 5a. Invalid non-numeric TTL rejected with -22 and 0 procs spawned */
        {
            int c = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
            CHECK(c >= 0 && connect(c, (struct sockaddr *)&addr, sizeof(addr)) == 0, "T16-5a connect");
            (void)send(c, "PREWARM bogus face_pickup", 25, MSG_NOSIGNAL);
            (void)cam_prov_sock_server_poll_once(&srv, 0);
            memset(resp, 0, sizeof(resp));
            ssize_t rn = recv(c, resp, sizeof(resp) - 1u, MSG_DONTWAIT);
            close(c);
            struct cam_prov_snapshot sn;
            cam_prov_ctrl_get_snapshot(&ctrl, &sn);
            CHECK(rn > 0 && strstr(resp, "ERR -22") != NULL && sn.resident_procs == 0u,
                  "T16-5a non-numeric PREWARM ttl rejected Fail-Closed with resident=0");
        }

        /* 5b. Client requests huge 999999ms TTL -> server HARD-CLAMPS to 1500ms!
         *     Disconnect client -> prewarm stays active; repeat PREWARM at +1000ms does NOT extend deadline;
         *     at +1500ms tick forces A10 reclaim -> IDLE resident=0 binderfs=0! */
        {
            uint64_t t_pw = m.clock_ms;
            int c = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
            CHECK(c >= 0 && connect(c, (struct sockaddr *)&addr, sizeof(addr)) == 0, "T16-5b connect");
            (void)send(c, "PREWARM 999999 face_pickup", 26, MSG_NOSIGNAL);
            (void)cam_prov_sock_server_poll_once(&srv, 0);
            memset(resp, 0, sizeof(resp));
            ssize_t rn = recv(c, resp, sizeof(resp) - 1u, MSG_DONTWAIT);
            close(c);
            /* Disconnect of PREWARM client must NOT prematurely kill prewarm */
            (void)cam_prov_sock_server_poll_once(&srv, 0);
            struct cam_prov_snapshot sn;
            cam_prov_ctrl_get_snapshot(&ctrl, &sn);
            CHECK(rn > 0 && strstr(resp, "OK READY prewarm=1 ttl=1500") != NULL &&
                  sn.prewarm_active && sn.active_leases == 0u && sn.resident_procs > 0u &&
                  sn.prewarm_deadline_ms == t_pw + 1500ULL,
                  "T16-5b PREWARM 999999 hard-clamped to 1500ms and survives client disconnect");
            CHECK(cam_prov_ctrl_recommended_epoll_timeout_ms(&ctrl) <= 25,
                  "T16-5b active PREWARM tightens epoll timeout <= 25ms");

            /* Repeat PREWARM at +1000ms MUST NOT extend prewarm_deadline_ms! */
            m.clock_ms = t_pw + 1000ULL;
            int c2 = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
            CHECK(c2 >= 0 && connect(c2, (struct sockaddr *)&addr, sizeof(addr)) == 0, "T16-5b repeat connect");
            (void)send(c2, "PREWARM 1500 face_pickup", 24, MSG_NOSIGNAL);
            (void)cam_prov_sock_server_poll_once(&srv, 0);
            memset(resp, 0, sizeof(resp));
            rn = recv(c2, resp, sizeof(resp) - 1u, MSG_DONTWAIT);
            close(c2);
            cam_prov_ctrl_get_snapshot(&ctrl, &sn);
            CHECK(rn > 0 && strstr(resp, "ttl=500") != NULL && sn.prewarm_deadline_ms == t_pw + 1500ULL,
                  "T16-5b repeat PREWARM never extends deadline past original 1500ms hard cap");

            /* At +1499ms still warm; at +1500ms forced A10 reclaim -> IDLE resident=0 binderfs=0! */
            m.clock_ms = t_pw + 1499ULL;
            (void)cam_prov_sock_server_poll_once(&srv, 0);
            cam_prov_ctrl_get_snapshot(&ctrl, &sn);
            CHECK(sn.prewarm_active && sn.resident_procs > 0u, "T16-5b still warm at +1499ms");

            m.clock_ms = t_pw + 1500ULL;
            (void)cam_prov_sock_server_poll_once(&srv, 0);
            cam_prov_ctrl_get_snapshot(&ctrl, &sn);
            CHECK(sn.state == CAM_PROV_STATE_IDLE && !sn.prewarm_active &&
                  sn.resident_procs == 0u && !sn.binderfs_mounted &&
                  sn.reclaim_count == 1ULL && sn.prewarm_expired_reclaim_count == 1ULL,
                  "T16-5b PREWARM 1500ms expiry forced A10 reclaim -> IDLE resident=0 binderfs=0 (no backoff)");
        }

        /* 5c. Sub-minimum TTL (50ms) clamps to 200ms AND STARTING-state expiry forces A10 reclaim! */
        {
            m.probe_ready_after = 99; /* hold in STARTING */
            m.probe_calls = 0;
            uint64_t t_pw = m.clock_ms;
            int c = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
            CHECK(c >= 0 && connect(c, (struct sockaddr *)&addr, sizeof(addr)) == 0, "T16-5c connect");
            (void)send(c, "PREWARM 50 face_pickup", 22, MSG_NOSIGNAL);
            (void)cam_prov_sock_server_poll_once(&srv, 0);
            memset(resp, 0, sizeof(resp));
            ssize_t rn = recv(c, resp, sizeof(resp) - 1u, MSG_DONTWAIT);
            close(c);
            (void)cam_prov_sock_server_poll_once(&srv, 0);
            struct cam_prov_snapshot sn;
            cam_prov_ctrl_get_snapshot(&ctrl, &sn);
            CHECK(rn > 0 && strstr(resp, "OK PREWARMING ttl=200") != NULL &&
                  sn.state == CAM_PROV_STATE_STARTING && sn.prewarm_active &&
                  sn.prewarm_deadline_ms == t_pw + 200ULL,
                  "T16-5c PREWARM 50 clamped to 200ms and holds STARTING");

            m.clock_ms = t_pw + 200ULL;
            (void)cam_prov_sock_server_poll_once(&srv, 0);
            cam_prov_ctrl_get_snapshot(&ctrl, &sn);
            CHECK(sn.state == CAM_PROV_STATE_IDLE && !sn.prewarm_active &&
                  sn.resident_procs == 0u && !sn.binderfs_mounted &&
                  sn.prewarm_expired_reclaim_count == 2ULL,
                  "T16-5c PREWARM expiry during STARTING forced A10 reclaim -> IDLE resident=0 binderfs=0");
        }

        /* 5d. PREWARM -> formal ACQUIRE coalesced takeover (zero second cold start, clears prewarm timer) */
        {
            m.probe_ready_after = 1;
            m.probe_calls = 0;
            uint64_t starts_before = 0ULL;
            struct cam_prov_snapshot sn;
            cam_prov_ctrl_get_snapshot(&ctrl, &sn);
            starts_before = sn.start_count;

            uint64_t t_pw = m.clock_ms;
            int cp = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
            CHECK(cp >= 0 && connect(cp, (struct sockaddr *)&addr, sizeof(addr)) == 0, "T16-5d prewarm connect");
            (void)send(cp, "PREWARM 1500 face_pickup", 24, MSG_NOSIGNAL);
            (void)cam_prov_sock_server_poll_once(&srv, 0);
            memset(resp, 0, sizeof(resp));
            ssize_t rn = recv(cp, resp, sizeof(resp) - 1u, MSG_DONTWAIT);
            close(cp);
            CHECK(rn > 0 && strstr(resp, "OK READY prewarm=1 ttl=1500") != NULL, "T16-5d prewarm ready");

            /* Formal ACQUIRE arrives at +400ms -> zero-cold-start coalesced takeover! */
            m.clock_ms = t_pw + 400ULL;
            int ca = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
            CHECK(ca >= 0 && connect(ca, (struct sockaddr *)&addr, sizeof(addr)) == 0, "T16-5d acquire connect");
            (void)send(ca, "ACQUIRE face_auth", 17, MSG_NOSIGNAL);
            (void)cam_prov_sock_server_poll_once(&srv, 0);
            memset(resp, 0, sizeof(resp));
            rn = recv(ca, resp, sizeof(resp) - 1u, MSG_DONTWAIT);
            cam_prov_ctrl_get_snapshot(&ctrl, &sn);
            CHECK(rn > 0 && strstr(resp, "OK READY lease=") != NULL &&
                  !sn.prewarm_active && sn.active_leases == 1u &&
                  sn.start_count == starts_before + 1ULL &&
                  sn.prewarm_coalesced_count == 1ULL,
                  "T16-5d formal ACQUIRE coalesced onto PREWARM with zero second cold start");

            /* Advance past old +1500ms prewarm deadline -> formal lease stays alive! */
            m.clock_ms = t_pw + 2500ULL;
            (void)cam_prov_sock_server_poll_once(&srv, 0);
            cam_prov_ctrl_get_snapshot(&ctrl, &sn);
            CHECK(sn.state == CAM_PROV_STATE_READY && sn.active_leases == 1u && sn.resident_procs > 0u,
                  "T16-5d formal lease survives past original prewarm deadline");

            /* Close formal client + advance idle_timeout_ms -> cleanly reclaims to resident=0 */
            close(ca);
            (void)cam_prov_sock_server_poll_once(&srv, 0);
            m.clock_ms += 5000ULL;
            (void)cam_prov_sock_server_poll_once(&srv, 0);
            cam_prov_ctrl_get_snapshot(&ctrl, &sn);
            CHECK(sn.state == CAM_PROV_STATE_IDLE && sn.resident_procs == 0u && !sn.binderfs_mounted,
                  "T16-5d formal lease release cleanly reclaims to IDLE resident=0 binderfs=0");
        }

        cam_prov_sock_server_close(&srv);
        cam_prov_ctrl_destroy(&ctrl);
        mock_env_destroy(&m);
        cleanup_fake_assets(&a);
    }

    /* T16-6: Barrier concurrency & edge hardening:
     *   6a. Concurrent RECLAIM FORCE + gen2 PREWARM during gen1 wait_sm_ready_locked MUST NOT clobber gen2
     *   6b. Repeat PREWARM arriving during STARTING after deadline expired forces immediate A10 reclaim
     *   6c. -EACCES from probe_sm_ready fails fast in 1 probe (0ms wasted wait) */
    {
        struct fake_assets a;
        setup_fake_assets(&a, td, "t16_races", false);
        struct cam_prov_config cfg;
        populate_cfg_from_assets(&cfg, &a, false);
        cfg.isolate_mount_ns = false;

        struct t16_sm_barrier_ctx sctx;
        memset(&sctx, 0, sizeof(sctx));
        mock_env_init(&sctx.base);
        sctx.base.probe_ready_after = 1;

        struct cam_prov_sys_ops ops = make_mock_ops();
        ops.spawn_service = t16_spawn_spy;
        ops.sleep_ms = t16_sleep_spy;
        ops.probe_sm_ready = t16_probe_sm_ready;

        struct cam_prov_ctrl ctrl;
        CHECK(cam_prov_ctrl_init(&ctrl, &cfg, &ops, &sctx) == 0, "T16-6 ctrl init");

        /* 6a: Re-entrant RECLAIM FORCE + gen2 PREWARM during gen1 barrier */
        sctx.reclaim_and_restart_ctrl = &ctrl;
        uint32_t clamped1 = 0u;
        bool rdy1 = false;
        struct cam_prov_snapshot sn1;
        int rc1 = cam_prov_ctrl_prewarm_nb(&ctrl, 1500u, "gen1_race", &clamped1, &rdy1, &sn1);
        struct cam_prov_snapshot sn_after;
        cam_prov_ctrl_get_snapshot(&ctrl, &sn_after);
        CHECK(rc1 == -ECANCELED && sctx.reclaimed_and_restarted &&
              sn_after.prewarm_active && sn_after.state == CAM_PROV_STATE_READY &&
              sn_after.resident_procs > 0u,
              "T16-6a gen1 barrier cancellation NEVER clobbered gen2 prewarm_active or killed gen2 stack");
        CHECK(cam_prov_ctrl_reclaim_now(&ctrl, true) == 0, "T16-6a reclaim gen2");

        /* 6b: Expired PREWARM during STARTING forces immediate A10 reclaim on repeat PREWARM */
        sctx.reclaim_and_restart_ctrl = NULL;
        sctx.base.probe_ready_after = 99;
        sctx.base.probe_calls = 0;
        uint64_t t_st = sctx.base.clock_ms;
        CHECK(cam_prov_ctrl_prewarm_nb(&ctrl, 200u, "st_exp", &clamped1, &rdy1, &sn1) == 0 &&
              !rdy1 && sn1.state == CAM_PROV_STATE_STARTING && sn1.prewarm_active,
              "T16-6b PREWARM 200 entered STARTING");
        sctx.base.clock_ms = t_st + 250ULL;
        int rc_rep = cam_prov_ctrl_prewarm_nb(&ctrl, 1500u, "st_rep", &clamped1, &rdy1, &sn1);
        cam_prov_ctrl_get_snapshot(&ctrl, &sn_after);
        CHECK(rc_rep == -EAGAIN && sn_after.state == CAM_PROV_STATE_IDLE &&
              !sn_after.prewarm_active && sn_after.resident_procs == 0u && !sn_after.binderfs_mounted,
              "T16-6b repeat PREWARM on expired STARTING forced A10 reclaim -> IDLE resident=0");

        /* 6c: -EACCES probe_sm_ready fails fast (1 probe, 0 sleeps) */
        sctx.return_eacces = true;
        sctx.binder_probes = 0;
        sctx.sleep_calls = 0;
        sctx.base.probe_ready_after = 1;
        sctx.base.probe_calls = 0;
        uint64_t lid = 0ULL;
        CHECK(cam_prov_ctrl_acquire(&ctrl, "t16_eacces", &lid, &sn1) == 0 && lid > 0ULL &&
              sctx.binder_probes == 1 && sctx.sleep_calls == 0,
              "T16-6c -EACCES from probe_sm_ready failed fast in 1 probe with 0ms sleep");
        CHECK(cam_prov_ctrl_release(&ctrl, lid) == 0, "T16-6c release");
        (void)cam_prov_ctrl_reclaim_now(&ctrl, true);
        cam_prov_ctrl_destroy(&ctrl);
        mock_env_destroy(&sctx.base);
        cleanup_fake_assets(&a);
    }
}

int main(int argc, char **argv)
{
    int cm = maybe_run_pdeathsig_child_mode(argc, argv);
    if (cm >= 0) return cm;
    int cm2 = maybe_run_core_limit_child_mode(argc, argv);
    if (cm2 >= 0) return cm2;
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
    test_t11_b000028_exit_code_logging_and_vndsm_symlink(td);
    test_t12_b000030_d1_eperm_failclosed_and_cgroup_sweep(td);
    test_t13_b000033_d1_gcb_service_lifecycle(td);
    test_t14_b000036_p0_2_rlimit_health_and_backoff(td);
    test_t15_b000041_t4_exif_tz_and_sdsr_version_sync(td);
    test_t16_b000046_r10_tier1a_and_prewarm(td);
    int fd1 = count_open_fds();
    int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : -1;
    (void)rmdir(td);

    CHECK(fd_delta == 0, "strict fd_delta == 0");
    printf("TEST_R8_R10_CAM_S1_PROVIDER_CTRL pass=%d fail=%d fd_delta=%d\n", g_pass, g_fail, fd_delta);
    return (g_fail == 0 && fd_delta == 0) ? 0 : 1;
}
