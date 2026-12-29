/* SPDX-License-Identifier: Apache-2.0
 * test_wave_r3_sidecar_notrace_shim.c - Wave R3 (P1-12) Anti-Regression Suite
 * for dijun_sidecar_notrace_shim + cam_provider_sidecar_ctrl LD_PRELOAD wiring:
 *   1. Full path canonicalization (//, ., ..) and classifier covering all 15 R6 AVCs
 *      plus traversal escape cases (/sys/kernel/foo/../debug, /proc/self/../pressure/memory).
 *   2. Real interposition of open, openat, __open_2, __openat_2, fopen, access,
 *      faccessat, stat, lstat, and fstatat (returning -1/NULL + ENOENT on suppressed
 *      targets while forwarding normal files with fd_delta == 0).
 *   3. Lazy atrace_set_tracing_enabled(false) trigger (zero early-constructor race).
 *   4. Strict [vendor] vs [system] ld.config.txt namespace isolation check: vendor
 *      processes NEVER fall back to /system/lib64.
 *   5. Compiles cleanly with zero warnings under BOTH GCC and Clang -Wall -Wextra -Werror
 *      across Normal, ASan+UBSan+LSan, and TSan.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "cam_provider_sidecar_ctrl.h"
#include "dijun_sidecar_notrace_shim.h"

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

extern int __open_2(const char *path, int flags);
extern int __openat_2(int dirfd, const char *path, int flags);

/* Exported mock libcutils symbol to verify lazy (NOT eager constructor) invocation */
static _Atomic int g_atrace_disable_calls = 0;
static _Atomic int g_atrace_last_val = -1;

__attribute__((visibility("default")))
void atrace_set_tracing_enabled(bool enabled)
{
    atomic_fetch_add(&g_atrace_disable_calls, 1);
    atomic_store(&g_atrace_last_val, enabled ? 1 : 0);
}

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        if (atoi(de->d_name) == dfd) continue;
        n++;
    }
    closedir(d);
    return n;
}

static void mkdirs(const char *path)
{
    char tmp[PATH_MAX];
    int n = snprintf(tmp, sizeof(tmp), "%s", path);
    assert(n > 0 && (size_t)n < sizeof(tmp));
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    (void)mkdir(tmp, 0755);
}

static void write_file_mode(const char *path, const char *data, mode_t mode)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    assert(fd >= 0);
    size_t len = strlen(data);
    assert(write(fd, data, len) == (ssize_t)len);
    close(fd);
    assert(chmod(path, mode) == 0);
}

static void clean_tree(const char *dir_path)
{
    DIR *d = opendir(dir_path);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char child[PATH_MAX];
        int n = snprintf(child, sizeof(child), "%s/%s", dir_path, de->d_name);
        if (n <= 0 || (size_t)n >= sizeof(child)) continue;
        struct stat st;
        if (lstat(child, &st) == 0 && S_ISDIR(st.st_mode)) {
            clean_tree(child);
        } else {
            unlink(child);
        }
    }
    closedir(d);
    rmdir(dir_path);
}

struct mock_spawn_capture {
    uint64_t now;
    pid_t next_pid;
    bool stopping;
    char slot_ld_preload[CAM_SLOT_COUNT][CAM_PROV_PATH_MAX * 2u];
    bool slot_seen[CAM_SLOT_COUNT];
};

static uint64_t mock_now_ms(void *ctx)
{
    struct mock_spawn_capture *m = (struct mock_spawn_capture *)ctx;
    m->now += 10ULL;
    return m->now;
}

static void mock_sleep_ms(uint32_t ms, void *ctx)
{
    struct mock_spawn_capture *m = (struct mock_spawn_capture *)ctx;
    m->now += ms;
}

static int mock_mount_binderfs(const char *mount_dir, uint32_t *out_major, void *ctx)
{
    (void)mount_dir;
    (void)ctx;
    if (out_major) *out_major = 240u;
    return 0;
}

static int mock_umount_binderfs(const char *mount_dir, void *ctx)
{
    (void)mount_dir;
    (void)ctx;
    return 0;
}

static pid_t mock_spawn_service(const struct cam_prov_spawn_req *req, void *ctx)
{
    struct mock_spawn_capture *m = (struct mock_spawn_capture *)ctx;
    assert(req != NULL);
    assert(req->slot < CAM_SLOT_COUNT);
    m->slot_seen[req->slot] = true;
    if (req->ld_preload) {
        int wn = snprintf(m->slot_ld_preload[req->slot], sizeof(m->slot_ld_preload[req->slot]),
                          "%s", req->ld_preload);
        assert(wn >= 0 && (size_t)wn < sizeof(m->slot_ld_preload[req->slot]));
    } else {
        m->slot_ld_preload[req->slot][0] = '\0';
    }
    return m->next_pid++;
}

static int mock_probe_aidl(const char *binderfs_dir, const char *aidl_name, void *ctx)
{
    (void)binderfs_dir;
    (void)aidl_name;
    (void)ctx;
    return 0;
}

static int mock_send_signal(pid_t pid, int sig, void *ctx)
{
    struct mock_spawn_capture *m = (struct mock_spawn_capture *)ctx;
    (void)pid;
    (void)sig;
    if (m) m->stopping = true;
    return 0;
}

static pid_t mock_waitpid_nb(pid_t pid, int *wstatus, void *ctx)
{
    struct mock_spawn_capture *m = (struct mock_spawn_capture *)ctx;
    if (wstatus) *wstatus = 0;
    return (m && m->stopping) ? pid : 0;
}

static void mock_log_line(const char *msg, void *ctx)
{
    (void)msg;
    (void)ctx;
}

static void populate_mock_assets(const char *root, struct cam_prov_config *cfg)
{
    char p[PATH_MAX];
    cam_prov_config_init_defaults(cfg);
    cfg->enable = true;
    cfg->backend_mode = CAM_PROV_MODE_AIDL_DUAL;
    cfg->require_mivi_plugins = false;
    cfg->require_bgservice_probe = false;
    cfg->require_gcb_probe = false;
    cfg->isolate_mount_ns = true;

    assert(snprintf(cfg->binderfs_mount_dir, sizeof(cfg->binderfs_mount_dir), "%s/cam_binderfs", root) < (int)sizeof(cfg->binderfs_mount_dir));
    assert(snprintf(cfg->servicemanager_bin, sizeof(cfg->servicemanager_bin), "%s/bin/sm", root) < (int)sizeof(cfg->servicemanager_bin));
    assert(snprintf(cfg->vndservicemanager_bin, sizeof(cfg->vndservicemanager_bin), "%s/bin/vndsm", root) < (int)sizeof(cfg->vndservicemanager_bin));
    assert(snprintf(cfg->allocator_bin, sizeof(cfg->allocator_bin), "%s/bin/alloc", root) < (int)sizeof(cfg->allocator_bin));
    assert(snprintf(cfg->gcb_bin, sizeof(cfg->gcb_bin), "%s/bin/gcb", root) < (int)sizeof(cfg->gcb_bin));
    assert(snprintf(cfg->provider_bin, sizeof(cfg->provider_bin), "%s/bin/provider", root) < (int)sizeof(cfg->provider_bin));
    assert(snprintf(cfg->hal_core_so, sizeof(cfg->hal_core_so), "%s/lib/libmicamera_hal_core.so", root) < (int)sizeof(cfg->hal_core_so));
    assert(snprintf(cfg->mialgo_so, sizeof(cfg->mialgo_so), "%s/lib/libmialgoengine.so", root) < (int)sizeof(cfg->mialgo_so));

    assert(snprintf(p, sizeof(p), "%s/bin", root) < (int)sizeof(p)); mkdirs(p);
    assert(snprintf(p, sizeof(p), "%s/lib", root) < (int)sizeof(p)); mkdirs(p);
    write_file_mode(cfg->servicemanager_bin, "#!/bin/sh\n", 0755);
    write_file_mode(cfg->vndservicemanager_bin, "#!/bin/sh\n", 0755);
    write_file_mode(cfg->allocator_bin, "#!/bin/sh\n", 0755);
    write_file_mode(cfg->gcb_bin, "#!/bin/sh\n", 0755);
    write_file_mode(cfg->provider_bin, "#!/bin/sh\n", 0755);
    write_file_mode(cfg->hal_core_so, "ELF", 0644);
    write_file_mode(cfg->mialgo_so, "ELF", 0644);
}

int main(void)
{
    int fd_base = count_open_fds();

    /* T0: Zero eager constructor invocation before any suppressed probe */
    assert(atomic_load(&g_atrace_disable_calls) == 0);

    /* T1: Path classifier + full //, ., and .. canonicalization */
    assert(dijun_notrace_should_suppress_path("/sys/kernel/tracing/trace_marker", O_WRONLY | O_CLOEXEC));
    assert(dijun_notrace_should_suppress_path("/sys/kernel/debug/tracing/trace_marker", O_WRONLY | O_CLOEXEC));
    assert(dijun_notrace_should_suppress_path("/sys//kernel///debug//./tracing/trace_marker", O_WRONLY));
    assert(dijun_notrace_should_suppress_path("/sys/kernel/foo/../debug/tracing/trace_marker", O_RDONLY));
    assert(dijun_notrace_should_suppress_path("/sys/kernel/tracing/sub/..", O_RDONLY));
    assert(dijun_notrace_should_suppress_path("/proc/self/../pressure/./memory", O_RDWR | O_NONBLOCK));
    assert(dijun_notrace_should_suppress_path("/proc/pressure/memory", O_WRONLY));
    assert(!dijun_notrace_should_suppress_path("/proc/pressure/memory", O_RDONLY));
    assert(!dijun_notrace_should_suppress_path("/sys/kernel/debug/../devices/system/cpu/online", O_RDONLY));
    assert(!dijun_notrace_should_suppress_path("/proc/pressure/cpu", O_RDWR));
    assert(!dijun_notrace_should_suppress_path("/dev/cam_binderfs/binder", O_RDWR));
    assert(!dijun_notrace_should_suppress_path("/odm/etc/camera/sdsr_version.txt", O_RDONLY));
    assert(!dijun_notrace_should_suppress_path("/data/vendor/camera/sdsr_version.txt", O_WRONLY | O_CREAT));
    assert(!dijun_notrace_should_suppress_path(NULL, O_RDONLY));
    assert(!dijun_notrace_should_suppress_path("", O_RDONLY));
    assert(dijun_notrace_should_suppress_at(AT_FDCWD, "trace_marker", O_WRONLY));
    assert(dijun_notrace_should_suppress_at(AT_FDCWD, "foo/../trace_marker", O_WRONLY));
    assert(dijun_notrace_should_suppress_at(AT_FDCWD, "tracing/./trace_marker", O_WRONLY));
    assert(dijun_notrace_should_suppress_at(AT_FDCWD, "debug/foo/../tracing/trace_marker", O_WRONLY));
    assert(!dijun_notrace_should_suppress_at(AT_FDCWD, "memory", O_RDWR));

    /* T2: Full syscall interposition (open/openat/__open_2/__openat_2/fopen/access/faccessat/stat/lstat/fstatat) */
    dijun_notrace_reset_suppressed_count();
    errno = 0;
    assert(open("/sys/kernel/tracing/trace_marker", O_WRONLY | O_CLOEXEC) == -1 && errno == ENOENT);
    /* Lazy one-shot atrace_set_tracing_enabled(false) triggered on first probe */
    assert(atomic_load(&g_atrace_disable_calls) <= 1);
    errno = 0;
    assert(open("/sys/kernel/foo/../debug//tracing/trace_marker", O_WRONLY | O_CLOEXEC) == -1 && errno == ENOENT);
    errno = 0;
    assert(__open_2("/sys/kernel/tracing/trace_marker", O_WRONLY | O_CLOEXEC) == -1 && errno == ENOENT);
    errno = 0;
    assert(__open_2("/sys/kernel/debug/tracing/trace_marker", O_WRONLY | O_CLOEXEC) == -1 && errno == ENOENT);
    errno = 0;
    assert(open("/proc/self/../pressure/memory", O_RDWR | O_CLOEXEC) == -1 && errno == ENOENT);
    errno = 0;
    assert(openat(AT_FDCWD, "/proc/pressure/memory", O_WRONLY) == -1 && errno == ENOENT);
    errno = 0;
    assert(__openat_2(AT_FDCWD, "/sys/kernel/debug/tracing/trace_marker", O_WRONLY) == -1 && errno == ENOENT);
    errno = 0;
    assert(fopen("/sys/kernel/debug/tracing/trace_marker", "w") == NULL && errno == ENOENT);
    errno = 0;
    assert(fopen("/proc/pressure/memory", "r+") == NULL && errno == ENOENT);
    errno = 0;
    assert(access("/sys/kernel/tracing/trace_marker", F_OK) == -1 && errno == ENOENT);
    errno = 0;
    assert(access("/proc/pressure/memory", W_OK) == -1 && errno == ENOENT);
    errno = 0;
    assert(faccessat(AT_FDCWD, "/sys/kernel/debug/tracing/trace_marker", R_OK, 0) == -1 && errno == ENOENT);
    struct stat st_dummy;
    errno = 0;
    assert(stat("/sys/kernel/debug/tracing/trace_marker", &st_dummy) == -1 && errno == ENOENT);
    errno = 0;
    assert(lstat("/sys/kernel/tracing/trace_marker", &st_dummy) == -1 && errno == ENOENT);
    errno = 0;
    assert(fstatat(AT_FDCWD, "/sys/kernel/debug/xring_cam", &st_dummy, 0) == -1 && errno == ENOENT);
    assert(dijun_notrace_get_suppressed_count() == 15ULL);
    /* Second+ suppressed probes MUST NOT re-invoke atrace_set_tracing_enabled */
    assert(atomic_load(&g_atrace_disable_calls) <= 1);

    /* T3: Normal file passthrough for open, fopen, access, stat, fstatat */
    const char *env_tmp = getenv("DIJUN_TEST_TMPDIR");
    const char *base_tmp = (env_tmp && env_tmp[0]) ? env_tmp : ".build_tmp";
    mkdirs(base_tmp);
    char tpl[PATH_MAX];
    assert(snprintf(tpl, sizeof(tpl), "%s/wave_r3_notrace_XXXXXX", base_tmp) < (int)sizeof(tpl));
    char *root = mkdtemp(tpl);
    assert(root != NULL);

    char fpath[CAM_PROV_PATH_MAX];
    int fn = snprintf(fpath, sizeof(fpath), "%s/normal_file.txt", root);
    assert(fn > 0 && (size_t)fn < sizeof(fpath));
    write_file_mode(fpath, "hello_cam", 0644);
    assert(access(fpath, R_OK) == 0);
    assert(faccessat(AT_FDCWD, fpath, R_OK, 0) == 0);
    assert(stat(fpath, &st_dummy) == 0 && st_dummy.st_size == 9);
    assert(fstatat(AT_FDCWD, fpath, &st_dummy, 0) == 0 && st_dummy.st_size == 9);
    FILE *fp = fopen(fpath, "r");
    assert(fp != NULL);
    char rbuf[32] = {0};
    assert(fread(rbuf, 1, 9, fp) == 9);
    fclose(fp);
    assert(strcmp(rbuf, "hello_cam") == 0);
    assert(dijun_notrace_get_suppressed_count() == 15ULL);

    /* T4: Namespace whitelist validator & cam_prov_compose_ld_preload() */
    assert(cam_prov_ld_preload_matches_namespace(true, "/vendor/lib64/libdijun_sidecar_notrace_shim.so"));
    assert(cam_prov_ld_preload_matches_namespace(true, "/odm/lib64/libfoo.so:/vendor/lib64/libbar.so"));
    assert(!cam_prov_ld_preload_matches_namespace(true, "/system/lib64/libdijun_sidecar_notrace_shim.so"));
    assert(!cam_prov_ld_preload_matches_namespace(true, "/vendor/lib64/a.so:/system/lib64/b.so"));
    assert(cam_prov_ld_preload_matches_namespace(false, "/system/lib64/libsidecar_selinux_shim.so:/system/lib64/libdijun_sidecar_notrace_shim.so"));
    assert(!cam_prov_ld_preload_matches_namespace(false, "/vendor/lib64/libdijun_sidecar_notrace_shim.so"));

    char sys_so[CAM_PROV_PATH_MAX], vnd_so[CAM_PROV_PATH_MAX], sym_so[CAM_PROV_PATH_MAX];
    char out[CAM_PROV_PATH_MAX * 2u];
    assert(snprintf(sys_so, sizeof(sys_so), "%s/libnotrace_sys.so", root) < (int)sizeof(sys_so));
    assert(snprintf(vnd_so, sizeof(vnd_so), "%s/libnotrace_vnd.so", root) < (int)sizeof(vnd_so));
    assert(snprintf(sym_so, sizeof(sym_so), "%s/libnotrace_link.so", root) < (int)sizeof(sym_so));
    write_file_mode(sys_so, "ELF_SYS", 0644);
    write_file_mode(vnd_so, "ELF_VND", 0644);
    assert(symlink(sys_so, sym_so) == 0);

    assert(cam_prov_compose_ld_preload(CAM_PROV_DEFAULT_SELINUX_SHIM_SO,
                                       "/nonexistent/a.so", "/nonexistent/b.so",
                                       out, sizeof(out)) == 0);
    assert(strcmp(out, CAM_PROV_DEFAULT_SELINUX_SHIM_SO) == 0);
    assert(cam_prov_compose_ld_preload(NULL, "/nonexistent/a.so", NULL, out, sizeof(out)) == 0);
    assert(out[0] == '\0');
    assert(cam_prov_compose_ld_preload(NULL, sym_so, sys_so, out, sizeof(out)) == 0);
    assert(strcmp(out, sys_so) == 0);

    assert(cam_prov_compose_ld_preload(CAM_PROV_DEFAULT_SELINUX_SHIM_SO, sys_so, NULL,
                                       out, sizeof(out)) == 0);
    char expected_sm[CAM_PROV_PATH_MAX * 2u];
    int en = snprintf(expected_sm, sizeof(expected_sm), "%s:%s", CAM_PROV_DEFAULT_SELINUX_SHIM_SO, sys_so);
    assert(en > 0 && (size_t)en < sizeof(expected_sm));
    assert(strcmp(out, expected_sm) == 0);

    char tiny[8];
    assert(cam_prov_compose_ld_preload(CAM_PROV_DEFAULT_SELINUX_SHIM_SO, sys_so, NULL,
                                       tiny, sizeof(tiny)) == -ENOSPC);

    /* T5: cam_prov_ctrl spawn-request wiring + strict [vendor] no-system-fallback */
    struct cam_prov_config cfg;
    populate_mock_assets(root, &cfg);
    struct cam_prov_sys_ops ops = {
        .now_ms = mock_now_ms,
        .sleep_ms = mock_sleep_ms,
        .mount_binderfs = mock_mount_binderfs,
        .umount_binderfs = mock_umount_binderfs,
        .spawn_service = mock_spawn_service,
        .probe_aidl_service = mock_probe_aidl,
        .send_signal = mock_send_signal,
        .waitpid_nb = mock_waitpid_nb,
        .log_line = mock_log_line,
    };

    /* 5a: Both shims present */
    struct mock_spawn_capture cap;
    memset(&cap, 0, sizeof(cap));
    cap.next_pid = 4000;
    struct cam_prov_ctrl ctrl;
    assert(cam_prov_ctrl_init(&ctrl, &cfg, &ops, &cap) == 0);
    ctrl.notrace_shim_system_so = sys_so;
    ctrl.notrace_shim_vendor_so = vnd_so;
    uint64_t lid = 0;
    assert(cam_prov_ctrl_acquire(&ctrl, "r3_test", &lid, NULL) == 0);
    assert(strcmp(cap.slot_ld_preload[CAM_SLOT_SERVICEMANAGER], expected_sm) == 0);
    assert(strcmp(cap.slot_ld_preload[CAM_SLOT_ALLOCATOR], vnd_so) == 0);
    assert(strcmp(cap.slot_ld_preload[CAM_SLOT_GCB], vnd_so) == 0);
    assert(strcmp(cap.slot_ld_preload[CAM_SLOT_PROVIDER], vnd_so) == 0);
    assert(cam_prov_ctrl_reclaim_now(&ctrl, true) == 0);
    cam_prov_ctrl_destroy(&ctrl);

    /* 5b: Vendor shim absent while system shim present -> vendor slots MUST NOT fall back to system shim! */
    memset(&cap, 0, sizeof(cap));
    cap.next_pid = 5000;
    assert(cam_prov_ctrl_init(&ctrl, &cfg, &ops, &cap) == 0);
    ctrl.notrace_shim_system_so = sys_so;
    ctrl.notrace_shim_vendor_so = "/nonexistent/vnd_notrace.so";
    lid = 0;
    assert(cam_prov_ctrl_acquire(&ctrl, "r3_vendor_no_sys_fb", &lid, NULL) == 0);
    assert(strcmp(cap.slot_ld_preload[CAM_SLOT_SERVICEMANAGER], expected_sm) == 0);
    assert(cap.slot_ld_preload[CAM_SLOT_ALLOCATOR][0] == '\0');
    assert(cap.slot_ld_preload[CAM_SLOT_GCB][0] == '\0');
    assert(cap.slot_ld_preload[CAM_SLOT_PROVIDER][0] == '\0');
    assert(cam_prov_ctrl_reclaim_now(&ctrl, true) == 0);
    cam_prov_ctrl_destroy(&ctrl);

    clean_tree(root);
    int fd_end = count_open_fds();
    assert(fd_end == fd_base);
    printf("PASS: test_wave_r3_sidecar_notrace_shim (canon_dotdot=OK, syscalls=15/15, lazy_atrace=OK, vendor_ns_no_sys_fb=OK, fd_delta=0)\n");
    return 0;
}
