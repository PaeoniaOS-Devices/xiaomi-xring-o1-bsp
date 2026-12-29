/* SPDX-License-Identifier: Apache-2.0 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "idle_maint_util.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

void im_close_fd(int *fd_ptr)
{
    if (!fd_ptr || *fd_ptr < 0) {
        return;
    }
    int fd = *fd_ptr;
    *fd_ptr = -1;
    /* Do not retry close() on EINTR on Linux to avoid closing a reused fd. */
    (void)close(fd);
}

uint64_t im_mono_now_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0u;
    }
    if (ts.tv_sec < 0 || ts.tv_nsec < 0) {
        return 0u;
    }
    uint64_t sec_ms = im_sat_mul_u64((uint64_t)ts.tv_sec, 1000u);
    uint64_t nsec_ms = (uint64_t)(ts.tv_nsec / 1000000L);
    return im_sat_add_u64(sec_ms, nsec_ms);
}

uint64_t im_sat_add_u64(uint64_t a, uint64_t b)
{
    return (b > UINT64_MAX - a) ? UINT64_MAX : (a + b);
}

uint64_t im_sat_mul_u64(uint64_t a, uint64_t b)
{
    if (a == 0u || b == 0u) {
        return 0u;
    }
    return (a > UINT64_MAX / b) ? UINT64_MAX : (a * b);
}

void im_sleep_ms(uint32_t ms)
{
    if (ms == 0u) {
        return;
    }
    struct timespec req;
    struct timespec rem;
    req.tv_sec = (time_t)(ms / 1000u);
    req.tv_nsec = (long)(ms % 1000u) * 1000000L;
    while (nanosleep(&req, &rem) < 0 && errno == EINTR) {
        req = rem;
    }
}

size_t im_strnlen_s(const char *s, size_t max_len)
{
    if (!s || max_len == 0u) {
        return 0u;
    }
    size_t i = 0u;
    while (i < max_len && s[i] != '\0') {
        ++i;
    }
    return i;
}

int im_copy_bounded(char *dst, size_t dst_cap, const char *src, size_t max_src)
{
    if (!dst || dst_cap == 0u) {
        return -EINVAL;
    }
    if (!src) {
        dst[0] = '\0';
        return -EINVAL;
    }
    size_t len = im_strnlen_s(src, max_src + 1u);
    if (len > max_src || len >= dst_cap) {
        dst[0] = '\0';
        return -ENAMETOOLONG;
    }
    if (len > 0u) {
        memcpy(dst, src, len);
    }
    dst[len] = '\0';
    return 0;
}

int im_copy_slice(char *dst, size_t dst_cap, const char *src, size_t src_len)
{
    if (!dst || dst_cap == 0u) {
        return -EINVAL;
    }
    if (!src && src_len > 0u) {
        dst[0] = '\0';
        return -EINVAL;
    }
    if (src_len >= dst_cap) {
        dst[0] = '\0';
        return -ENAMETOOLONG;
    }
    if (src_len > 0u) {
        memcpy(dst, src, src_len);
    }
    dst[src_len] = '\0';
    return 0;
}

void im_set_diag(char *diag, size_t diag_cap, const char *msg)
{
    if (!diag || diag_cap == 0u) {
        return;
    }
    if (!msg) {
        diag[0] = '\0';
        return;
    }
    size_t n = im_strnlen_s(msg, diag_cap - 1u);
    size_t out_n = 0u;
    for (size_t i = 0u; i < n; ++i) {
        unsigned char c = (unsigned char)msg[i];
        /* Scrub control chars so diagnostic strings never inject newlines/CR */
        diag[out_n++] = (c < 0x20u || c == 0x7Fu) ? ' ' : (char)c;
    }
    diag[out_n] = '\0';
}

bool im_has_ctrl_chars(const char *s, size_t len)
{
    if (!s) {
        return true;
    }
    for (size_t i = 0u; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20u || c == 0x7Fu) {
            return true;
        }
    }
    return false;
}

bool im_has_dotdot_segment(const char *path, size_t len)
{
    size_t i = 0u;
    while (i < len) {
        while (i < len && path[i] == '/') {
            ++i;
        }
        if (i >= len) {
            break;
        }
        size_t start = i;
        while (i < len && path[i] != '/') {
            ++i;
        }
        size_t seg_len = i - start;
        if (seg_len == 2u && path[start] == '.' && path[start + 1u] == '.') {
            return true;
        }
    }
    return false;
}

static bool has_dot_or_dotdot_or_double_slash(const char *path, size_t len)
{
    for (size_t i = 0u; i + 1u < len; ++i) {
        if (path[i] == '/' && path[i + 1u] == '/') {
            return true;
        }
    }
    size_t i = 0u;
    while (i < len) {
        if (path[i] == '/') {
            ++i;
            continue;
        }
        size_t start = i;
        while (i < len && path[i] != '/') {
            ++i;
        }
        size_t seg_len = i - start;
        if (seg_len == 1u && path[start] == '.') {
            return true;
        }
        if (seg_len == 2u && path[start] == '.' && path[start + 1u] == '.') {
            return true;
        }
    }
    return false;
}

static bool is_digits_only(const char *s, size_t len)
{
    if (len == 0u) {
        return false;
    }
    for (size_t i = 0u; i < len; ++i) {
        if (s[i] < '0' || s[i] > '9') {
            return false;
        }
    }
    return true;
}

static bool seg_eq(const char *s, size_t slen, const char *lit)
{
    size_t llen = im_strnlen_s(lit, 32u);
    return slen == llen && memcmp(s, lit, llen) == 0;
}

static bool has_magic_proc_or_dev_fd(const char *path, size_t len)
{
    /* Match absolute /dev/fd and /proc/{self,thread-self,<pid>}/{fd,root,cwd} */
    if (len < 7u || path[0] != '/') {
        return false;
    }
    const char *s1 = path + 1u;
    size_t rem = len - 1u;
    const char *p1 = memchr(s1, '/', rem);
    size_t l1 = p1 ? (size_t)(p1 - s1) : rem;
    if (!p1) {
        return false;
    }
    const char *s2 = p1 + 1u;
    rem = len - (size_t)(s2 - path);
    const char *p2 = memchr(s2, '/', rem);
    size_t l2 = p2 ? (size_t)(p2 - s2) : rem;

    if (seg_eq(s1, l1, "dev") && seg_eq(s2, l2, "fd")) {
        return true;
    }
    if (seg_eq(s1, l1, "proc") && p2) {
        bool pid_seg = seg_eq(s2, l2, "self") ||
                       seg_eq(s2, l2, "thread-self") ||
                       is_digits_only(s2, l2);
        if (pid_seg) {
            const char *s3 = p2 + 1u;
            size_t rem3 = len - (size_t)(s3 - path);
            const char *p3 = memchr(s3, '/', rem3);
            size_t l3 = p3 ? (size_t)(p3 - s3) : rem3;
            if (seg_eq(s3, l3, "fd") || seg_eq(s3, l3, "root") || seg_eq(s3, l3, "cwd")) {
                return true;
            }
        }
    }
    return false;
}

int im_validate_safe_path(const char *path, size_t max_len, bool require_abs)
{
    if (!path || max_len == 0u) {
        return -EINVAL;
    }
    size_t len = im_strnlen_s(path, max_len + 1u);
    if (len == 0u) {
        return -EINVAL;
    }
    if (len > max_len) {
        return -ENAMETOOLONG;
    }
    if (im_has_ctrl_chars(path, len)) {
        return -EINVAL;
    }
    if (require_abs && path[0] != '/') {
        return -EINVAL;
    }
    if (!require_abs && path[0] == '/') {
        return -EINVAL;
    }
    if (has_dot_or_dotdot_or_double_slash(path, len)) {
        return -EINVAL;
    }
    if (require_abs && has_magic_proc_or_dev_fd(path, len)) {
        return -EINVAL;
    }
    for (size_t i = 0u; i < len; ++i) {
        char c = path[i];
        if (c == ';' || c == '|' || c == '`' || c == '$' || c == '\\') {
            return -EINVAL;
        }
    }
    return 0;
}

bool im_is_forbidden_write_path(const char *path)
{
    if (!path || path[0] == '\0') {
        return false;
    }
    static const char *const k_forbidden_substrings[] = {
        "/cpufreq/",
        "/gpufreq/",
        "/ddr_devfreq/",
        "/l3_devfreq/",
        "/npu_freq/",
        "/devfreq/",
        "/thermal/",
        "/cooling_device",
        "/power_supply/",
        "/xm_power/",
        "/devices/virtual/xm_power/",
        "/backlight/",
        "/sys/devices/system/cpu/",
        "/sys/kernel/",
        "/sys/module/",
        "/sys/firmware/",
        "/sys/power/",
        "/etc/",
        "/proc/",
        "/dev/",
    };
    size_t len = im_strnlen_s(path, DIJUN_IM_PATH_MAX * 2u);
    for (size_t i = 0u; i < sizeof(k_forbidden_substrings) / sizeof(k_forbidden_substrings[0]); ++i) {
        const char *sub = k_forbidden_substrings[i];
        size_t slen = im_strnlen_s(sub, 64u);
        if (slen > len) {
            continue;
        }
        for (size_t p = 0u; p + slen <= len; ++p) {
            if (memcmp(path + p, sub, slen) == 0) {
                return true;
            }
        }
    }
    return false;
}

bool im_is_allowed_ufs_write_path(const char *path)
{
    if (!path || path[0] == '\0') {
        return false;
    }
    if (im_is_forbidden_write_path(path)) {
        return false;
    }
    /* Strict exact allowlist: only verified FBO/CLD trigger leaves, never auto_hibern8/block_suspend/debug */
    static const char *const k_allowed_exact[] = {
        DIJUN_IM_UFS_FBO_OP_CTRL_PATH,
        DIJUN_IM_UFS_CLD_TRIGGER_PATH,
    };
    size_t len = im_strnlen_s(path, DIJUN_IM_PATH_MAX * 2u);
    for (size_t i = 0u; i < sizeof(k_allowed_exact) / sizeof(k_allowed_exact[0]); ++i) {
        size_t alen = im_strnlen_s(k_allowed_exact[i], DIJUN_IM_PATH_MAX);
        if (len == alen && memcmp(path, k_allowed_exact[i], alen) == 0) {
            return true;
        }
    }
    return false;
}

int im_validate_socket_path(const char *path)
{
    struct sockaddr_un dummy;
    const size_t max_sun = sizeof(dummy.sun_path) - 1u;
    size_t cap = (DIJUN_IM_SOCK_PATH_MAX - 1u < max_sun)
                     ? (DIJUN_IM_SOCK_PATH_MAX - 1u)
                     : max_sun;
    int rc = im_validate_safe_path(path, cap, true);
    if (rc != 0) {
        return rc;
    }
    size_t len = im_strnlen_s(path, cap + 1u);
    if (len > 1u && path[len - 1u] == '/') {
        return -EINVAL;
    }
    return 0;
}

int im_split_parent_leaf(const char *abs_path, char *parent, size_t parent_cap,
                         char *leaf, size_t leaf_cap)
{
    if (!abs_path || !parent || !leaf || parent_cap < 2u || leaf_cap < 2u) {
        return -EINVAL;
    }
    int rc = im_validate_safe_path(abs_path, DIJUN_IM_PATH_MAX * 2u, true);
    if (rc != 0) {
        return rc;
    }
    size_t len = im_strnlen_s(abs_path, DIJUN_IM_PATH_MAX * 2u + 1u);
    if (len <= 1u || abs_path[len - 1u] == '/') {
        return -EINVAL;
    }
    size_t slash = len - 1u;
    while (slash > 0u && abs_path[slash] != '/') {
        --slash;
    }
    if (slash == 0u) {
        rc = im_copy_slice(parent, parent_cap, "/", 1u);
    } else {
        rc = im_copy_slice(parent, parent_cap, abs_path, slash);
    }
    if (rc != 0) {
        return rc;
    }
    return im_copy_slice(leaf, leaf_cap, abs_path + slash + 1u, len - slash - 1u);
}

int im_join_sysroot_path(const char *sysroot, const char *rel_or_abs,
                         char *out, size_t out_cap)
{
    if (!out || out_cap == 0u || !rel_or_abs) {
        return -EINVAL;
    }
    out[0] = '\0';
    int rc = im_validate_safe_path(rel_or_abs, DIJUN_IM_PATH_MAX - 1u, true);
    if (rc != 0) {
        return rc;
    }
    size_t rlen = im_strnlen_s(rel_or_abs, DIJUN_IM_PATH_MAX);
    size_t slen = 0u;
    if (sysroot && sysroot[0] != '\0') {
        rc = im_validate_safe_path(sysroot, DIJUN_IM_PATH_MAX - 1u, true);
        if (rc != 0) {
            return rc;
        }
        slen = im_strnlen_s(sysroot, DIJUN_IM_PATH_MAX);
        while (slen > 1u && sysroot[slen - 1u] == '/') {
            --slen;
        }
        if (slen == 1u && sysroot[0] == '/') {
            slen = 0u;
        }
    }
    if (slen > out_cap - 1u || rlen > (out_cap - 1u - slen)) {
        return -ENAMETOOLONG;
    }
    if (slen > 0u) {
        memcpy(out, sysroot, slen);
    }
    memcpy(out + slen, rel_or_abs, rlen);
    out[slen + rlen] = '\0';
    return 0;
}

int im_parse_u64_strict(const char *s, size_t len, uint64_t *out)
{
    if (!s || !out || len == 0u) {
        return -EINVAL;
    }
    uint64_t acc = 0u;
    for (size_t i = 0u; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (c < '0' || c > '9') {
            return -EINVAL;
        }
        uint64_t d = (uint64_t)(c - '0');
        if (acc > (UINT64_MAX - d) / 10u) {
            return -ERANGE;
        }
        acc = acc * 10u + d;
    }
    *out = acc;
    return 0;
}

int im_parse_i64_strict(const char *s, size_t len, int64_t *out)
{
    if (!s || !out || len == 0u) {
        return -EINVAL;
    }
    size_t pos = 0u;
    bool neg = false;
    if (s[0] == '-') {
        neg = true;
        pos = 1u;
    } else if (s[0] == '+') {
        pos = 1u;
    }
    if (pos >= len) {
        return -EINVAL;
    }
    uint64_t mag = 0u;
    int rc = im_parse_u64_strict(s + pos, len - pos, &mag);
    if (rc != 0) {
        return rc;
    }
    if (neg) {
        uint64_t min_mag = (uint64_t)INT64_MAX + 1u;
        if (mag > min_mag) {
            return -ERANGE;
        }
        if (mag == min_mag) {
            *out = INT64_MIN;
        } else {
            *out = -(int64_t)mag;
        }
    } else {
        if (mag > (uint64_t)INT64_MAX) {
            return -ERANGE;
        }
        *out = (int64_t)mag;
    }
    return 0;
}

int im_parse_bool_strict(const char *s, size_t len, bool *out)
{
    if (!s || !out || len == 0u) {
        return -EINVAL;
    }
    if ((len == 1u && s[0] == '1') ||
        (len == 4u && memcmp(s, "true", 4u) == 0) ||
        (len == 3u && memcmp(s, "yes", 3u) == 0)) {
        *out = true;
        return 0;
    }
    if ((len == 1u && s[0] == '0') ||
        (len == 5u && memcmp(s, "false", 5u) == 0) ||
        (len == 2u && memcmp(s, "no", 2u) == 0)) {
        *out = false;
        return 0;
    }
    return -EINVAL;
}

static int im_check_reg_fd(int fd, uint64_t *out_size)
{
    struct stat st;
    if (fstat(fd, &st) != 0) {
        return -errno;
    }
    if (S_ISDIR(st.st_mode)) {
        return -EISDIR;
    }
    if (!S_ISREG(st.st_mode)) {
        return -EINVAL;
    }
    if (out_size) {
        *out_size = (st.st_size > 0) ? (uint64_t)st.st_size : 0u;
    }
    return 0;
}

static int walk_dir_chain(int start_fd, const char *rel, size_t rel_len, int *out_dirfd)
{
    int dirfd = start_fd;
    size_t pos = 0u;
    while (pos < rel_len) {
        size_t start = pos;
        while (pos < rel_len && rel[pos] != '/') {
            ++pos;
        }
        size_t seg_len = pos - start;
        if (seg_len == 0u || seg_len >= NAME_MAX + 1u) {
            im_close_fd(&dirfd);
            return -EINVAL;
        }
        char seg[NAME_MAX + 1u];
        memcpy(seg, rel + start, seg_len);
        seg[seg_len] = '\0';
        if ((seg_len == 1u && seg[0] == '.') ||
            (seg_len == 2u && seg[0] == '.' && seg[1] == '.')) {
            im_close_fd(&dirfd);
            return -EINVAL;
        }

        int next_dir = openat(dirfd, seg, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next_dir < 0) {
            int err = errno;
            if (err == ENOTDIR) {
                struct stat lst;
                if (fstatat(dirfd, seg, &lst, AT_SYMLINK_NOFOLLOW) == 0 &&
                    S_ISLNK(lst.st_mode)) {
                    err = ELOOP;
                }
            }
            im_close_fd(&dirfd);
            return -err;
        }
        im_close_fd(&dirfd);
        dirfd = next_dir;

        if (pos < rel_len && rel[pos] == '/') {
            ++pos;
        }
    }
    *out_dirfd = dirfd;
    return 0;
}

int im_open_abs_dir_no_symlink_chain(const char *abs_dir, int *out_dirfd)
{
    if (!abs_dir || !out_dirfd) {
        return -EINVAL;
    }
    *out_dirfd = -1;
    int rc = im_validate_safe_path(abs_dir, DIJUN_IM_PATH_MAX * 2u, true);
    if (rc != 0) {
        return rc;
    }
    size_t len = im_strnlen_s(abs_dir, DIJUN_IM_PATH_MAX * 2u + 1u);
    while (len > 1u && abs_dir[len - 1u] == '/') {
        --len;
    }
    int root_fd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (root_fd < 0) {
        return -errno;
    }
    if (len == 1u) {
        *out_dirfd = root_fd;
        return 0;
    }
    return walk_dir_chain(root_fd, abs_dir + 1u, len - 1u, out_dirfd);
}

int im_open_abs_reg_no_symlink_chain(const char *abs_path, int flags_rw,
                                     int *out_fd, uint64_t *out_size)
{
    if (!abs_path || !out_fd) {
        return -EINVAL;
    }
    *out_fd = -1;
    if (out_size) {
        *out_size = 0u;
    }
    char parent[DIJUN_IM_PATH_MAX * 2u];
    char leaf[NAME_MAX + 1u];
    int rc = im_split_parent_leaf(abs_path, parent, sizeof(parent), leaf, sizeof(leaf));
    if (rc != 0) {
        return rc;
    }
    int dirfd = -1;
    rc = im_open_abs_dir_no_symlink_chain(parent, &dirfd);
    if (rc != 0) {
        return rc;
    }
    int fd = openat(dirfd, leaf, flags_rw | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    int err = errno;
    im_close_fd(&dirfd);
    if (fd < 0) {
        return -err;
    }
    rc = im_check_reg_fd(fd, out_size);
    if (rc != 0) {
        im_close_fd(&fd);
        return rc;
    }
    *out_fd = fd;
    return 0;
}

int im_open_reg_leaf_ro(const char *path, int *out_fd)
{
    /* Strictly reserved for read-only sysfs class and device telemetry
     * where Linux kernel exposes class directory symlinks. Leaf stays O_NOFOLLOW. */
    if (!path || !out_fd) {
        return -EINVAL;
    }
    *out_fd = -1;
    int rc = im_validate_safe_path(path, DIJUN_IM_PATH_MAX * 2u, true);
    if (rc != 0) {
        return rc;
    }
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        return -errno;
    }
    rc = im_check_reg_fd(fd, NULL);
    if (rc != 0) {
        im_close_fd(&fd);
        return rc;
    }
    *out_fd = fd;
    return 0;
}

int im_open_reg_no_symlink_chain_ro(const char *root_dir, const char *rel_path,
                                    int *out_fd, uint64_t *out_size)
{
    if (!root_dir || !rel_path || !out_fd) {
        return -EINVAL;
    }
    *out_fd = -1;
    if (out_size) {
        *out_size = 0u;
    }
    int rc = im_validate_safe_path(rel_path, DIJUN_IM_PATH_MAX - 1u, false);
    if (rc != 0) {
        return rc;
    }
    size_t rlen = im_strnlen_s(rel_path, DIJUN_IM_PATH_MAX);
    if (rel_path[rlen - 1u] == '/') {
        return -EISDIR;
    }

    int dirfd = -1;
    rc = im_open_abs_dir_no_symlink_chain(root_dir, &dirfd);
    if (rc != 0) {
        return rc;
    }

    size_t slash = rlen;
    while (slash > 0u && rel_path[slash - 1u] != '/') {
        --slash;
    }
    if (slash > 0u) {
        int sub_fd = -1;
        rc = walk_dir_chain(dirfd, rel_path, slash - 1u, &sub_fd);
        if (rc != 0) {
            return rc;
        }
        dirfd = sub_fd;
    }
    size_t leaf_len = rlen - slash;
    if (leaf_len == 0u || leaf_len >= NAME_MAX + 1u) {
        im_close_fd(&dirfd);
        return -ENAMETOOLONG;
    }
    char leaf[NAME_MAX + 1u];
    memcpy(leaf, rel_path + slash, leaf_len);
    leaf[leaf_len] = '\0';

    int fd = openat(dirfd, leaf, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    int err = errno;
    im_close_fd(&dirfd);
    if (fd < 0) {
        return -err;
    }
    rc = im_check_reg_fd(fd, out_size);
    if (rc != 0) {
        im_close_fd(&fd);
        return rc;
    }
    *out_fd = fd;
    return 0;
}

static int read_fd_exact_bounded(int fd, char *buf, size_t cap, size_t *out_len)
{
    size_t total = 0u;
    size_t limit = cap - 1u;
    while (total < limit) {
        ssize_t n = read(fd, buf + total, limit - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            buf[0] = '\0';
            return -errno;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }

    if (total == limit) {
        char probe = 0;
        ssize_t extra = 0;
        do {
            extra = read(fd, &probe, 1u);
        } while (extra < 0 && errno == EINTR);
        if (extra > 0) {
            buf[0] = '\0';
            return -EFBIG;
        }
        if (extra < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
            buf[0] = '\0';
            return -errno;
        }
    }

    buf[total] = '\0';
    if (out_len) {
        *out_len = total;
    }
    return 0;
}

int im_read_file_exact_bounded(const char *path, char *buf, size_t cap,
                               size_t *out_len)
{
    if (!path || !buf || cap < 2u) {
        return -EINVAL;
    }
    buf[0] = '\0';
    if (out_len) {
        *out_len = 0u;
    }
    int fd = -1;
    int rc = im_open_reg_leaf_ro(path, &fd);
    if (rc != 0) {
        return rc;
    }
    rc = read_fd_exact_bounded(fd, buf, cap, out_len);
    im_close_fd(&fd);
    return rc;
}

int im_read_file_exact_no_symlink(const char *path, char *buf, size_t cap,
                                  size_t *out_len)
{
    if (!path || !buf || cap < 2u) {
        return -EINVAL;
    }
    buf[0] = '\0';
    if (out_len) {
        *out_len = 0u;
    }
    int fd = -1;
    int rc = im_open_abs_reg_no_symlink_chain(path, O_RDONLY, &fd, NULL);
    if (rc != 0) {
        return rc;
    }
    rc = read_fd_exact_bounded(fd, buf, cap, out_len);
    im_close_fd(&fd);
    return rc;
}

static size_t im_trim_line(const char *buf, size_t len, const char **out_start)
{
    size_t s = 0u;
    size_t e = len;
    while (s < e && (buf[s] == ' ' || buf[s] == '\t')) {
        ++s;
    }
    while (e > s && (buf[e - 1u] == '\n' || buf[e - 1u] == '\r' ||
                     buf[e - 1u] == ' ' || buf[e - 1u] == '\t')) {
        --e;
    }
    *out_start = buf + s;
    return e - s;
}

int im_read_first_line_i64(const char *path, int64_t *out)
{
    if (!path || !out) {
        return -EINVAL;
    }
    char buf[128];
    size_t n = 0u;
    int rc = im_read_file_exact_bounded(path, buf, sizeof(buf), &n);
    if (rc != 0) {
        return rc;
    }
    size_t line_len = n;
    for (size_t i = 0u; i < n; ++i) {
        if (buf[i] == '\n') {
            line_len = i;
            break;
        }
    }
    const char *start = NULL;
    size_t tlen = im_trim_line(buf, line_len, &start);
    if (tlen == 0u || im_has_ctrl_chars(start, tlen)) {
        return -EINVAL;
    }
    return im_parse_i64_strict(start, tlen, out);
}

int im_read_first_line_str(const char *path, char *out, size_t out_cap)
{
    if (!path || !out || out_cap < 2u) {
        return -EINVAL;
    }
    out[0] = '\0';
    char buf[256];
    size_t n = 0u;
    int rc = im_read_file_exact_bounded(path, buf, sizeof(buf), &n);
    if (rc != 0) {
        return rc;
    }
    size_t line_len = n;
    for (size_t i = 0u; i < n; ++i) {
        if (buf[i] == '\n') {
            line_len = i;
            break;
        }
    }
    const char *start = NULL;
    size_t tlen = im_trim_line(buf, line_len, &start);
    if (im_has_ctrl_chars(start, tlen)) {
        return -EINVAL;
    }
    return im_copy_slice(out, out_cap, start, tlen);
}

static int write_all_fd(int fd, const char *data, size_t len)
{
    size_t off = 0u;
    while (off < len) {
        ssize_t n = write(fd, data + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        if (n == 0) {
            return -EIO;
        }
        off += (size_t)n;
    }
    return 0;
}

int im_write_node_exact(const char *path, const char *data, size_t len)
{
    if (!path || !data || len == 0u) {
        return -EINVAL;
    }
    if (im_is_forbidden_write_path(path)) {
        return -EACCES;
    }
    int fd = -1;
    int rc = im_open_abs_reg_no_symlink_chain(path, O_WRONLY, &fd, NULL);
    if (rc != 0) {
        return rc;
    }
    rc = write_all_fd(fd, data, len);
    im_close_fd(&fd);
    return rc;
}

int im_write_state_atomic(const char *path, const char *data, size_t len)
{
    if (!path || !data || len == 0u) {
        return -EINVAL;
    }
    if (im_is_forbidden_write_path(path)) {
        return -EACCES;
    }
    char parent[DIJUN_IM_PATH_MAX * 2u];
    char leaf[NAME_MAX + 1u];
    int rc = im_split_parent_leaf(path, parent, sizeof(parent), leaf, sizeof(leaf));
    if (rc != 0) {
        return rc;
    }
    int dirfd = -1;
    rc = im_open_abs_dir_no_symlink_chain(parent, &dirfd);
    if (rc != 0) {
        return rc;
    }
    char tmp_name[NAME_MAX + 1u];
    int tn = snprintf(tmp_name, sizeof(tmp_name), ".%s.tmp.%d", leaf, (int)getpid());
    if (tn <= 0 || tn >= (int)sizeof(tmp_name)) {
        im_close_fd(&dirfd);
        return -ENAMETOOLONG;
    }
    int fd = openat(dirfd, tmp_name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0 && errno == EEXIST) {
        (void)unlinkat(dirfd, tmp_name, 0);
        fd = openat(dirfd, tmp_name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    }
    if (fd < 0) {
        rc = -errno;
        im_close_fd(&dirfd);
        return rc;
    }
    rc = write_all_fd(fd, data, len);
    if (rc == 0 && fsync(fd) != 0) {
        rc = -errno;
    }
    im_close_fd(&fd);
    if (rc == 0) {
        if (renameat(dirfd, tmp_name, dirfd, leaf) != 0) {
            rc = -errno;
            (void)unlinkat(dirfd, tmp_name, 0);
        }
    } else {
        (void)unlinkat(dirfd, tmp_name, 0);
    }
    im_close_fd(&dirfd);
    return rc;
}
