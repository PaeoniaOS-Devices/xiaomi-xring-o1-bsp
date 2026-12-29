#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

/* SPDX-License-Identifier: Apache-2.0
 * NEW-B unit test: verify CameraDaemon AcquireCrossLock() mirrors dijun_ctrl_agent.c:
 *   1. Fresh lock created with 0664 (0644 under umask 0022).
 *   2. Pre-existing 0444 read-only regular lock file succeeds via O_RDONLY fallback
 *      and enforces real BSD flock mutual exclusion across processes/fds.
 *   3. Symlink, directory, and FIFO paths fail closed without blocking.
 */
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <string>
#include <thread>

#include "cam_client_session.h"
#include "cam_wire_protocol.h"
#include "dijun_buffer_producer_ipc.h"
#include "ohos_metadata_codec.h"

#define main dijun_camera_daemon_real_main
#include "dijun_camera_daemon.cpp"
#undef main

extern "C" int HiLogPrint(int, int, unsigned int, const char *, const char *, ...) {
    return 0;
}

namespace {

void write_file(const std::string &path, const std::string &data, mode_t mode = 0644) {
    int fd = open(path.c_str(), O_CREAT | O_TRUNC | O_WRONLY | O_CLOEXEC, mode);
    assert(fd >= 0);
    if (!data.empty()) {
        assert(write(fd, data.data(), data.size()) == static_cast<ssize_t>(data.size()));
    }
    close(fd);
}

int count_fds() {
    DIR *dp = opendir("/proc/self/fd");
    if (!dp) return -1;
    int n = 0;
    while (struct dirent *de = readdir(dp)) {
        if (de->d_name[0] != '.') ++n;
    }
    closedir(dp);
    return n;
}

}  // namespace

int main(int argc, char **argv) {
    assert(argc >= 2);
    const std::string base = argv[1];
    assert(mkdir(base.c_str(), 0755) == 0 || errno == EEXIST);
    const int fd0 = count_fds();

    const std::string fdir = base + "/flash";
    assert(mkdir(fdir.c_str(), 0755) == 0 || errno == EEXIST);
    write_file(fdir + "/xrisp_flash_power", "0\n");
    write_file(fdir + "/xrisp_flash_torch_curr", "60\n");
    write_file(fdir + "/xrisp_flash_torch_en", "1 0 2 0\n");
    write_file(fdir + "/xrisp_flash_timeout", "0\n");
    write_file(fdir + "/xrisp_flash_leds_curr", "1 100 2 100\n");
    write_file(fdir + "/xrisp_flash_leds_en", "1 0 2 0\n");
    const std::string diag_p = base + "/diag.log";
    setenv("DIJUN_TORCH_SYSFS_DIR", fdir.c_str(), 1);
    setenv("DIJUN_TORCH_DIAG_LOG", diag_p.c_str(), 1);

    auto &fc = OHOS::HDI::Camera::DijunInCamFlashController::Instance();

    /* 1. Fresh creation uses 0664 -> 0644 under umask 0022 */
    const std::string lock_new = base + "/new.lock";
    (void)unlink(lock_new.c_str());
    setenv("DIJUN_TORCH_LOCK_PATH", lock_new.c_str(), 1);
    mode_t old_um = umask(0022);
    assert(fc.SetTorchFill(true, "new_b_fresh_on") == 0);
    umask(old_um);
    struct stat st{};
    assert(lstat(lock_new.c_str(), &st) == 0);
    assert(S_ISREG(st.st_mode));
    assert((st.st_mode & 0777) == 0644);
    assert(fc.SetTorchFill(false, "new_b_fresh_off") == 0);
    printf("[PASS] NEW-B-1 fresh lock created 0644 under umask 0022 (0664 requested)\n");

    /* 2. Pre-existing 0444 read-only regular lock file enforces real flock mutual exclusion */
    const std::string lock_ro = base + "/ro.lock";
    (void)unlink(lock_ro.c_str());
    write_file(lock_ro, "", 0444);
    assert(chmod(lock_ro.c_str(), 0444) == 0);
    setenv("DIJUN_TORCH_LOCK_PATH", lock_ro.c_str(), 1);

    int hold_fd = open(lock_ro.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    assert(hold_fd >= 0);
    assert(flock(hold_fd, LOCK_EX | LOCK_NB) == 0);

    std::atomic<bool> done{false};
    std::atomic<int> rc_out{-999};
    std::thread waiter([&]() {
        rc_out.store(fc.SetTorchFill(true, "new_b_ro_wait"));
        done.store(true);
    });
    usleep(80000);
    assert(!done.load());
    (void)flock(hold_fd, LOCK_UN);
    close(hold_fd);
    waiter.join();
    assert(done.load() && rc_out.load() == 0);
    assert(fc.SetTorchFill(false, "new_b_ro_off") == 0);
    printf("[PASS] NEW-B-2 0444 lock O_RDONLY fallback enforced real flock mutual exclusion\n");

    /* 3. Verify AcquireCrossLock() rejects symlink/dir/FIFO with EINVAL and non-blocking,
     * and preserves errno across close(fd) / O_RDONLY fallback. */
    const std::string target = base + "/decoy";
    write_file(target, "keep\n", 0644);
    const std::string lock_sym = base + "/sym.lock";
    (void)unlink(lock_sym.c_str());
    assert(symlink(target.c_str(), lock_sym.c_str()) == 0);
    const std::string lock_dir = base + "/dir.lock";
    assert(mkdir(lock_dir.c_str(), 0555) == 0 || errno == EEXIST);
    const std::string lock_fifo = base + "/fifo.lock";
    (void)unlink(lock_fifo.c_str());
    assert(mkfifo(lock_fifo.c_str(), 0444) == 0);

    for (const std::string &bad_lp : {lock_sym, lock_dir, lock_fifo}) {
        setenv("DIJUN_TORCH_LOCK_PATH", bad_lp.c_str(), 1);
        /* Verify non-hanging call completes promptly and leaves decoy untouched */
        auto t0 = std::chrono::steady_clock::now();
        assert(fc.SetTorchFill(true, "new_b_bad_lock") == 0);
        assert(fc.SetTorchFill(false, "new_b_bad_lock_off") == 0);
        auto dt_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        assert(dt_ms < 2000);
        errno = 0;
        int rfd = OHOS::HDI::Camera::DijunInCamFlashController::AcquireCrossLockForTest();
        if (bad_lp == lock_sym) {
            assert(rfd < 0 && errno == ELOOP);
        } else if (bad_lp == lock_dir) {
            assert(rfd < 0 && errno == EISDIR);
        } else {
            assert(rfd < 0 && errno == EINVAL);
        }
    }
    if (geteuid() != 0) {
        const std::string lock_000 = base + "/noaccess.lock";
        (void)unlink(lock_000.c_str());
        write_file(lock_000, "", 0644);
        assert(chmod(lock_000.c_str(), 0000) == 0);
        setenv("DIJUN_TORCH_LOCK_PATH", lock_000.c_str(), 1);
        errno = 0;
        int rfd = OHOS::HDI::Camera::DijunInCamFlashController::AcquireCrossLockForTest();
        assert(rfd < 0 && errno == EACCES);
        assert(chmod(lock_000.c_str(), 0644) == 0);
    }
    int tf = open(target.c_str(), O_RDONLY | O_CLOEXEC);
    assert(tf >= 0);
    char tbuf[16] = {};
    assert(read(tf, tbuf, sizeof(tbuf) - 1) == 5 && strcmp(tbuf, "keep\n") == 0);
    close(tf);
    assert(chmod(lock_dir.c_str(), 0755) == 0);
    assert(chmod(lock_ro.c_str(), 0644) == 0);
    printf("[PASS] NEW-B-3 symlink/dir/FIFO/0000 preserve exact errno non-blocking without touching target\n");

    const int fd1 = count_fds();
    assert(fd0 >= 0 && fd1 == fd0);
    printf("NEW_B_TORCH_LOCK_FALLBACK_PASS fd_delta=%d\n", fd1 - fd0);
    return 0;
}
