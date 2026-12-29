/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DIJUN_TORCH_EXT_STATE_H
#define DIJUN_TORCH_EXT_STATE_H

/* ============================================================================
 * Track-2 <-> Track-6 Torch Single-Click 59% Cross-Track Contract Helpers
 *
 * Shared header included by `dijun_camera_daemon.cpp` (ARM64 production) and
 * host 3-mode unit tests (Normal / ASan+UBSan+LSan / TSan):
 *   1. Atomic persistence of `vendor_dir/torch_ext_power.state`
 *      (`powered=0|1\nlevel=<0..255>\n`) via tmp + fchmod(0644) + fsync +
 *      rename + parent dir fsync (O_NOFOLLOW, rejects symlink dir/target).
 *      Drives `dijun_ctrl_agent` zero-polling `inotify` watcher directly even
 *      if `UIExtensionAbility` was reclaimed under low memory.
 *   2. `SetFlashlight_V1_2` anti-overwrite guard: when torch transitions
 *      OFF -> ON with opaque `level >= 0.999f`, restores remembered brightness
 *      from `torch_state.conf` (e.g. 59% -> 59 mA/ch) without overwriting
 *      `torch_state.conf` or clobbering remembered brightness with 100% (250 mA).
 * ============================================================================ */

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static inline uint64_t dijun_torch_mono_ms_now(void)
{
    struct timespec ts{};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0 && ts.tv_sec >= 0) {
        return static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
               static_cast<uint64_t>(ts.tv_nsec) / 1000000ULL;
    }
    return 0ULL;
}

static inline void dijun_torch_read_boot_id(char *out, size_t cap)
{
    if (!out || cap < 2u) return;
    out[0] = '\0';
    const char *p = getenv("DIJUN_TORCH_BOOT_ID_PATH");
    if (!p || p[0] != '/') {
        p = "/proc/sys/kernel/random/boot_id";
    }
    int fd = open(p, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return;
    ssize_t n = read(fd, out, cap - 1u);
    close(fd);
    if (n <= 0) {
        out[0] = '\0';
        return;
    }
    out[n] = '\0';
    while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r' || out[n - 1] == ' ')) {
        out[--n] = '\0';
    }
}

static inline bool dijun_torch_ext_path_is_safe(const char *p)
{
    if (!p || p[0] != '/') return false;
    const size_t n = strlen(p);
    if (n < 2u || n >= 240u) return false;
    if (strstr(p, "..") != nullptr) return false;
    for (size_t i = 0u; i < n; ++i) {
        const unsigned char c = static_cast<unsigned char>(p[i]);
        if (c < 0x20u || c == 0x7fu) return false;
    }
    return true;
}

static inline bool dijun_torch_resolve_ext_power_path(char *out_path, size_t out_cap)
{
    if (!out_path || out_cap < 32u) return false;
    out_path[0] = '\0';

    const char *explicit_p = getenv("DIJUN_TORCH_EXT_POWER_STATE_PATH");
    if (explicit_p && explicit_p[0]) {
        if (!dijun_torch_ext_path_is_safe(explicit_p)) return false;
        int n = snprintf(out_path, out_cap, "%s", explicit_p);
        return (n > 0 && static_cast<size_t>(n) < out_cap);
    }

    const char *conf_p = getenv("DIJUN_TORCH_STATE_CONF_PATH");
    if (conf_p && conf_p[0] && dijun_torch_ext_path_is_safe(conf_p)) {
        const char *slash = strrchr(conf_p, '/');
        if (slash && slash > conf_p) {
            const size_t dlen = static_cast<size_t>(slash - conf_p);
            int n = snprintf(out_path, out_cap, "%.*s/torch_ext_power.state",
                             static_cast<int>(dlen), conf_p);
            return (n > 0 && static_cast<size_t>(n) < out_cap);
        }
    }

    int n = snprintf(out_path, out_cap, "/data/vendor/dijun/torch_ext_power.state");
    return (n > 0 && static_cast<size_t>(n) < out_cap);
}

static inline int dijun_torch_atomic_write_ext_power_state_ex(
    const char *dst_path,
    int powered,
    uint32_t level_0_255,
    int opaque_restore)
{
    if (!dijun_torch_ext_path_is_safe(dst_path)) return -EINVAL;

    const char *slash = strrchr(dst_path, '/');
    if (!slash || slash == dst_path || slash[1] == '\0') return -EINVAL;

    char dir_path[256];
    const size_t dlen = static_cast<size_t>(slash - dst_path);
    if (dlen >= sizeof(dir_path)) return -ENAMETOOLONG;
    memcpy(dir_path, dst_path, dlen);
    dir_path[dlen] = '\0';

    struct stat dst_dir_st{};
    if (lstat(dir_path, &dst_dir_st) != 0) return -errno;
    if (!S_ISDIR(dst_dir_st.st_mode)) return -ENOTDIR;

    struct stat existing_st{};
    if (lstat(dst_path, &existing_st) == 0) {
        if (S_ISLNK(existing_st.st_mode)) return -ELOOP;
        if (!S_ISREG(existing_st.st_mode)) return -EINVAL;
    }

    char tmp_path[280];
    int tn = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%ld",
                      dst_path, static_cast<long>(getpid()));
    if (tn <= 0 || static_cast<size_t>(tn) >= sizeof(tmp_path)) return -ENAMETOOLONG;

    int fd = open(tmp_path, O_CREAT | O_WRONLY | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) return -errno;
    (void)fchmod(fd, 0644);

    const uint32_t eff_lvl = powered ? ((level_0_255 > 255u) ? 255u : level_0_255) : 0u;
    const int eff_opaque = (powered && opaque_restore != 0) ? 1 : 0;
    const uint64_t now_mono_ms = dijun_torch_mono_ms_now();
    char boot_id[64];
    dijun_torch_read_boot_id(boot_id, sizeof(boot_id));

    char body[192];
    int bn = snprintf(body, sizeof(body),
                      "powered=%d\nlevel=%u\nopaque_restore=%d\nmono_ms=%llu\nboot_id=%s\n",
                      powered ? 1 : 0, eff_lvl, eff_opaque,
                      static_cast<unsigned long long>(now_mono_ms),
                      boot_id);
    if (bn <= 0 || static_cast<size_t>(bn) >= sizeof(body)) {
        close(fd);
        (void)unlink(tmp_path);
        return -EINVAL;
    }

    size_t written = 0u;
    while (written < static_cast<size_t>(bn)) {
        ssize_t w = write(fd, body + written, static_cast<size_t>(bn) - written);
        if (w < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            close(fd);
            (void)unlink(tmp_path);
            return e;
        }
        if (w == 0) {
            close(fd);
            (void)unlink(tmp_path);
            return -EIO;
        }
        written += static_cast<size_t>(w);
    }

    if (fsync(fd) != 0) {
        int e = -errno;
        close(fd);
        (void)unlink(tmp_path);
        return e;
    }
    if (close(fd) != 0) {
        int e = -errno;
        (void)unlink(tmp_path);
        return e;
    }

    if (rename(tmp_path, dst_path) != 0) {
        int e = -errno;
        (void)unlink(tmp_path);
        return e;
    }

    int dfd = open(dir_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd >= 0) {
        (void)fsync(dfd);
        close(dfd);
    }
    return 0;
}

static inline int dijun_torch_atomic_write_ext_power_state(
    const char *dst_path,
    int powered,
    uint32_t level_0_255)
{
    const int opaque = (powered && level_0_255 >= 255u) ? 1 : 0;
    return dijun_torch_atomic_write_ext_power_state_ex(dst_path, powered, level_0_255, opaque);
}

struct DijunTorchV12Decision {
    bool     turn_on;
    bool     blocked_shutoff;
    bool     opaque_click_restored;
    bool     update_mem_ma;
    uint32_t eff_per_ch_ma;
    uint32_t ext_level_0_255;
};

static inline DijunTorchV12Decision dijun_torch_decide_v12_transition(
    float level,
    bool was_torch_on,
    bool snap_shutoff,
    uint32_t remembered_per_ch_ma,
    uint32_t cap_per_ch_ma,
    uint32_t min_per_ch_ma,
    uint32_t max_per_ch_ma)
{
    DijunTorchV12Decision out{};
    if (level <= 0.0f) {
        out.turn_on = false;
        out.ext_level_0_255 = 0u;
        return out;
    }
    out.turn_on = true;
    if (snap_shutoff || cap_per_ch_ma == 0u) {
        out.blocked_shutoff = true;
        out.eff_per_ch_ma = 0u;
        return out;
    }

    const uint32_t eff_cap = (cap_per_ch_ma > max_per_ch_ma) ? max_per_ch_ma : cap_per_ch_ma;
    const bool is_opaque_click = (!was_torch_on && level >= 0.999f);
    if (is_opaque_click) {
        /* Anti-overwrite guard: background single-click OFF -> ON(1.0f) after LMK kill
         * restores remembered brightness (e.g. 59% -> 59 mA/ch) instead of blasting 100%,
         * and emits level=255 in torch_ext_power.state so dijun_ctrl_agent syncs + monitors. */
        uint32_t ma = remembered_per_ch_ma;
        if (ma < min_per_ch_ma) ma = min_per_ch_ma;
        if (ma > eff_cap) ma = eff_cap;
        out.opaque_click_restored = true;
        out.eff_per_ch_ma = ma;
        out.ext_level_0_255 = 255u;
        out.update_mem_ma = false;
        return out;
    }

    const float clamped = (level > 1.0f) ? 1.0f : level;
    uint32_t ma = static_cast<uint32_t>(clamped * static_cast<float>(max_per_ch_ma) + 0.5f);
    if (ma > eff_cap) ma = eff_cap;
    if (ma < min_per_ch_ma) ma = min_per_ch_ma;
    out.eff_per_ch_ma = ma;
    out.update_mem_ma = true;
    if (clamped >= 0.999f) {
        out.ext_level_0_255 = 255u;
    } else {
        uint32_t lv = static_cast<uint32_t>(clamped * 254.0f + 0.5f);
        if (lv < 1u) lv = 1u;
        if (lv > 254u) lv = 254u;
        out.ext_level_0_255 = lv;
    }
    return out;
}

#endif /* DIJUN_TORCH_EXT_STATE_H */
