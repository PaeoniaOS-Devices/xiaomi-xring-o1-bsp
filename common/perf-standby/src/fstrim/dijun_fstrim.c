/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * dijun_fstrim.c - Hardened pure-C FITRIM helper core implementation
 *
 * Security controls:
 *   1. Absolute path only; rejects control characters, empty/multi slashes,
 *      '.' and '..' segments, overlong segments (>255), and excessive depth (>32).
 *   2. Exact mountpoint allowlist ({"/data", "/metadata"} in production).
 *   3. Step-by-step open("/") + openat(..., O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)
 *      for intermediate ancestor traversal (requires only dir:search under DAC and
 *      SELinux Enforcing=1, avoiding rootfs dir:open/read denials), opening the final
 *      target mountpoint with O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC.
 *   4. fstat() verifies S_ISDIR and captures st_dev (major:minor).
 *   5. fstatfs() verifies allowlisted local filesystem magic (F2FS/EXT4/HMFS)
 *      and rejects ST_RDONLY mounts.
 *   6. /proc/self/mountinfo opened with O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
 *      verified S_ISREG (and PROC_SUPER_MAGIC for default production path), bounded
 *      to 2 MiB, scanned completely so stacked overmounts override earlier entries,
 *      cross-checked for exact root "/", st_dev major:minor, fstype matching fstatfs
 *      magic, and both VFS & superblock mount options containing "rw" without "ro".
 *   7. Guards against 64-bit start+len wrap-around and F2FS/HMFS kernel 32-bit
 *      unsigned int truncation of range.minlen (fs/f2fs/file.c:2648).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_fstrim.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/fs.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <unistd.h>

#if !defined(__cplusplus)
_Static_assert(sizeof(struct fstrim_range) == 24U,
               "struct fstrim_range ABI must be 24 bytes (3 x __u64)");
_Static_assert(sizeof(uint64_t) == 8U, "uint64_t must be 8 bytes");
#ifdef ST_RDONLY
_Static_assert((uint64_t)ST_RDONLY == DIJUN_ST_RDONLY_FLAG,
               "DIJUN_ST_RDONLY_FLAG must equal ST_RDONLY");
#endif
#endif

static const char *const k_default_allowlist[] = {
    "/data",
    "/metadata"
};

static const char k_default_mountinfo_path[] = "/proc/self/mountinfo";

static bool is_ascii_digit(unsigned char c)
{
    return (c >= (unsigned char)'0' && c <= (unsigned char)'9');
}

static bool is_octal_digit(unsigned char c)
{
    return (c >= (unsigned char)'0' && c <= (unsigned char)'7');
}

static bool str_eq(const char *a, const char *b)
{
    return (a != NULL && b != NULL && strcmp(a, b) == 0);
}

static void safe_close(int *fdp)
{
    if (fdp != NULL && *fdp >= 0) {
        int saved = errno;
        (void)close(*fdp);
        *fdp = -1;
        errno = saved;
    }
}

const char *dijun_fstrim_fs_name_for_magic(uint64_t magic)
{
    switch (magic) {
    case DIJUN_F2FS_SUPER_MAGIC:
        return "f2fs";
    case DIJUN_EXT4_SUPER_MAGIC:
        return "ext4";
    case DIJUN_HMFS_SUPER_MAGIC:
        return "hmfs";
    default:
        return NULL;
    }
}

const char *dijun_fstrim_errno_name(int errnum)
{
    switch (errnum) {
    case 0:
        return "NONE";
    case EPERM:
        return "EPERM";
    case ENOENT:
        return "ENOENT";
    case EINTR:
        return "EINTR";
    case EIO:
        return "EIO";
    case EBADF:
        return "EBADF";
    case EAGAIN:
        return "EAGAIN";
    case ENOMEM:
        return "ENOMEM";
    case EACCES:
        return "EACCES";
    case EFAULT:
        return "EFAULT";
    case EBUSY:
        return "EBUSY";
    case ENOTDIR:
        return "ENOTDIR";
    case EISDIR:
        return "EISDIR";
    case EINVAL:
        return "EINVAL";
    case EMFILE:
        return "EMFILE";
    case ENFILE:
        return "ENFILE";
    case ENOTTY:
        return "ENOTTY";
    case EFBIG:
        return "EFBIG";
    case ENOSPC:
        return "ENOSPC";
    case EROFS:
        return "EROFS";
    case ERANGE:
        return "ERANGE";
    case ENAMETOOLONG:
        return "ENAMETOOLONG";
    case ELOOP:
        return "ELOOP";
    case EOPNOTSUPP:
        return "EOPNOTSUPP";
#ifdef EUCLEAN
    case EUCLEAN:
        return "EUCLEAN";
#endif
#if defined(ENOTSUP) && (ENOTSUP != EOPNOTSUPP)
    case ENOTSUP:
        return "ENOTSUP";
#endif
#if defined(EWOULDBLOCK) && (EWOULDBLOCK != EAGAIN)
    case EWOULDBLOCK:
        return "EWOULDBLOCK";
#endif
    default:
        return "EOTHER";
    }
}

int dijun_fstrim_parse_size(const char *str, uint64_t *out)
{
    unsigned long long raw_val;
    uint64_t val;
    uint64_t mult = 1ULL;
    char *end = NULL;

    if (str == NULL || out == NULL || str[0] == '\0') {
        return -EINVAL;
    }

    /* Strictly reject leading whitespace, '+', '-', '0x', or non-digits. */
    if (!is_ascii_digit((unsigned char)str[0])) {
        return -EINVAL;
    }

    int saved_errno;

    errno = 0;
    raw_val = strtoull(str, &end, 10);
    saved_errno = errno;
    if (end == str) {
        return -EINVAL;
    }

    /* Validate unit suffix before reporting ERANGE so trailing garbage yields EINVAL. */
    if (*end != '\0') {
        if (str_eq(end, "K") || str_eq(end, "k") || str_eq(end, "KiB")) {
            mult = 1024ULL;
        } else if (str_eq(end, "M") || str_eq(end, "m") || str_eq(end, "MiB")) {
            mult = 1024ULL * 1024ULL;
        } else if (str_eq(end, "G") || str_eq(end, "g") || str_eq(end, "GiB")) {
            mult = 1024ULL * 1024ULL * 1024ULL;
        } else if (str_eq(end, "T") || str_eq(end, "t") || str_eq(end, "TiB")) {
            mult = 1024ULL * 1024ULL * 1024ULL * 1024ULL;
        } else {
            return -EINVAL;
        }
    }

    if (saved_errno == ERANGE || raw_val > (unsigned long long)UINT64_MAX) {
        return -ERANGE;
    }
    val = (uint64_t)raw_val;

    if (val > UINT64_MAX / mult) {
        return -ERANGE;
    }

    *out = val * mult;
    return 0;
}

int dijun_fstrim_canonicalize_path(const char *raw, char *out, size_t out_cap)
{
    size_t len;
    size_t i;
    size_t seg_count = 0;

    if (raw == NULL || out == NULL || out_cap < 2U) {
        return -EINVAL;
    }
    if (raw[0] != '/') {
        return -EINVAL;
    }

    len = strlen(raw);
    if (len >= (size_t)DIJUN_FSTRIM_PATH_MAX) {
        return -ENAMETOOLONG;
    }

    for (i = 0; i < len; ++i) {
        unsigned char uc = (unsigned char)raw[i];
        if (uc < 0x20U || uc == 0x7fU) {
            return -EINVAL;
        }
        if (uc == (unsigned char)'/' && (i + 1U) < len && raw[i + 1U] == '/') {
            return -EINVAL;
        }
    }

    /* Permit a single trailing slash on non-root paths (e.g. "/data/" -> "/data"). */
    if (len > 1U && raw[len - 1U] == '/') {
        len -= 1U;
    }
    if (len >= out_cap) {
        return -ENAMETOOLONG;
    }

    /* Validate every path segment against '.', '..', and length/depth limits. */
    i = 1U;
    while (i < len) {
        size_t start = i;
        size_t seg_len;
        while (i < len && raw[i] != '/') {
            ++i;
        }
        seg_len = i - start;
        if (seg_len == 0U) {
            return -EINVAL;
        }
        if (seg_len > (size_t)DIJUN_FSTRIM_NAME_MAX) {
            return -ENAMETOOLONG;
        }
        if ((seg_len == 1U && raw[start] == '.') ||
            (seg_len == 2U && raw[start] == '.' && raw[start + 1U] == '.')) {
            return -EINVAL;
        }
        ++seg_count;
        if (seg_count > (size_t)DIJUN_FSTRIM_MAX_SEGS) {
            return -EINVAL;
        }
        if (i < len && raw[i] == '/') {
            ++i;
        }
    }

    memcpy(out, raw, len);
    out[len] = '\0';
    return 0;
}

static bool is_path_allowlisted(const char *canon_path,
                                const struct dijun_fstrim_config *cfg)
{
    const char *const *list = k_default_allowlist;
    size_t count = sizeof(k_default_allowlist) / sizeof(k_default_allowlist[0]);
    size_t i;

    if (cfg != NULL && cfg->allowed_paths != NULL) {
        list = cfg->allowed_paths;
        count = cfg->allowed_count;
    }

    for (i = 0; i < count; ++i) {
        if (list[i] != NULL && strcmp(canon_path, list[i]) == 0) {
            return true;
        }
    }
    return false;
}

static int apply_opt_size(char key, const char *val_str,
                          struct dijun_fstrim_opts *opts,
                          const char **err_reason)
{
    uint64_t parsed = 0;
    int rc;

    if (val_str == NULL || val_str[0] == '\0') {
        *err_reason = "missing_option_value";
        return -EINVAL;
    }

    rc = dijun_fstrim_parse_size(val_str, &parsed);
    if (rc != 0) {
        *err_reason = (rc == -ERANGE) ? "size_overflow" : "invalid_size";
        return rc;
    }

    switch (key) {
    case 'o':
        opts->offset = parsed;
        opts->has_offset = true;
        return 0;
    case 'l':
        opts->length = parsed;
        opts->has_length = true;
        return 0;
    case 'm':
        opts->minlen = parsed;
        opts->has_minlen = true;
        return 0;
    default:
        *err_reason = "unknown_option";
        return -EINVAL;
    }
}

int dijun_fstrim_parse_argv(int argc, char *const argv[],
                            struct dijun_fstrim_opts *opts,
                            const char **err_reason)
{
    const char *dummy_reason = NULL;
    bool end_of_opts = false;
    int i;

    if (err_reason == NULL) {
        err_reason = &dummy_reason;
    }
    *err_reason = NULL;

    if (opts == NULL || argc < 1 || argv == NULL) {
        *err_reason = "invalid_argv";
        return -EINVAL;
    }

    memset(opts, 0, sizeof(*opts));
    opts->length = UINT64_MAX;

    for (i = 1; i < argc; ++i) {
        const char *arg = argv[i];
        if (arg == NULL) {
            *err_reason = "null_argv";
            return -EINVAL;
        }

        if (!end_of_opts && strcmp(arg, "--") == 0) {
            end_of_opts = true;
            continue;
        }

        if (!end_of_opts && arg[0] == '-' && arg[1] == '-') {
            if (strcmp(arg, "--help") == 0) {
                opts->show_help = true;
                return 0;
            }
            if (strcmp(arg, "--version") == 0) {
                opts->show_version = true;
                return 0;
            }
            if (strcmp(arg, "--verbose") == 0) {
                opts->verbose = true;
                continue;
            }
            if (strncmp(arg, "--offset=", 9) == 0) {
                int rc = apply_opt_size('o', arg + 9, opts, err_reason);
                if (rc != 0) {
                    return rc;
                }
                continue;
            }
            if (strcmp(arg, "--offset") == 0) {
                if (i + 1 >= argc) {
                    *err_reason = "missing_option_value";
                    return -EINVAL;
                }
                int rc = apply_opt_size('o', argv[++i], opts, err_reason);
                if (rc != 0) {
                    return rc;
                }
                continue;
            }
            if (strncmp(arg, "--length=", 9) == 0) {
                int rc = apply_opt_size('l', arg + 9, opts, err_reason);
                if (rc != 0) {
                    return rc;
                }
                continue;
            }
            if (strcmp(arg, "--length") == 0) {
                if (i + 1 >= argc) {
                    *err_reason = "missing_option_value";
                    return -EINVAL;
                }
                int rc = apply_opt_size('l', argv[++i], opts, err_reason);
                if (rc != 0) {
                    return rc;
                }
                continue;
            }
            if (strncmp(arg, "--minimum=", 10) == 0) {
                int rc = apply_opt_size('m', arg + 10, opts, err_reason);
                if (rc != 0) {
                    return rc;
                }
                continue;
            }
            if (strcmp(arg, "--minimum") == 0) {
                if (i + 1 >= argc) {
                    *err_reason = "missing_option_value";
                    return -EINVAL;
                }
                int rc = apply_opt_size('m', argv[++i], opts, err_reason);
                if (rc != 0) {
                    return rc;
                }
                continue;
            }
            *err_reason = "unknown_option";
            return -EINVAL;
        }

        if (!end_of_opts && arg[0] == '-' && arg[1] != '\0') {
            const char *p = arg + 1;
            while (*p != '\0') {
                char c = *p++;
                if (c == 'h') {
                    opts->show_help = true;
                    return 0;
                }
                if (c == 'V') {
                    opts->show_version = true;
                    return 0;
                }
                if (c == 'v') {
                    opts->verbose = true;
                    continue;
                }
                if (c == 'o' || c == 'l' || c == 'm') {
                    const char *val_str;
                    int rc;
                    if (*p != '\0') {
                        val_str = p;
                    } else {
                        if (i + 1 >= argc) {
                            *err_reason = "missing_option_value";
                            return -EINVAL;
                        }
                        val_str = argv[++i];
                    }
                    rc = apply_opt_size(c, val_str, opts, err_reason);
                    if (rc != 0) {
                        return rc;
                    }
                    break;
                }
                *err_reason = "unknown_option";
                return -EINVAL;
            }
            continue;
        }

        if (opts->raw_path != NULL) {
            *err_reason = "too_many_arguments";
            return -EINVAL;
        }
        opts->raw_path = arg;
    }

    if (opts->raw_path == NULL) {
        *err_reason = "missing_mountpoint";
        return -EINVAL;
    }

    return 0;
}

int dijun_fstrim_compute_range(const struct dijun_fstrim_opts *opts,
                               uint64_t *out_start,
                               uint64_t *out_len,
                               uint64_t *out_minlen,
                               const char **err_reason)
{
    const char *dummy = NULL;
    uint64_t start;
    uint64_t len;

    if (err_reason == NULL) {
        err_reason = &dummy;
    }
    *err_reason = NULL;

    if (opts == NULL || out_start == NULL || out_len == NULL || out_minlen == NULL) {
        *err_reason = "invalid_range";
        return -EINVAL;
    }

    start = opts->has_offset ? opts->offset : 0ULL;

    if (!opts->has_length) {
        if (start == UINT64_MAX) {
            *err_reason = "range_overflow";
            return -ERANGE;
        }
        /* Clamp implicit whole-filesystem length so start + len never wraps u64. */
        len = UINT64_MAX - start;
    } else {
        len = opts->length;
        if (len == 0ULL) {
            *err_reason = "zero_length";
            return -EINVAL;
        }
        if (start > UINT64_MAX - len) {
            *err_reason = "range_overflow";
            return -ERANGE;
        }
    }

    *out_start = start;
    *out_len = len;
    *out_minlen = opts->has_minlen ? opts->minlen : 0ULL;
    return 0;
}

static enum dijun_fstrim_rc map_open_errno(int errnum, const char **reason)
{
    switch (errnum) {
    case ELOOP:
        *reason = "symlink_rejected";
        return DIJUN_FSTRIM_ERR_UNSAFE;
    case ENOTDIR:
        *reason = "not_directory";
        return DIJUN_FSTRIM_ERR_UNSAFE;
    case ENOENT:
        *reason = "not_found";
        return DIJUN_FSTRIM_ERR_NOENT;
    case EPERM:
    case EACCES:
        *reason = "permission_denied";
        return DIJUN_FSTRIM_ERR_PERM;
    case EINTR:
        *reason = "interrupted";
        return DIJUN_FSTRIM_ERR_INTR;
    case EROFS:
        *reason = "readonly_fs";
        return DIJUN_FSTRIM_ERR_ROFS;
    case EBUSY:
        *reason = "device_busy";
        return DIJUN_FSTRIM_ERR_BUSY;
    default:
        *reason = "open_failed";
        return DIJUN_FSTRIM_ERR_IO;
    }
}

static enum dijun_fstrim_rc map_ioctl_errno(int errnum, const char **reason)
{
    switch (errnum) {
    case EOPNOTSUPP:
#if defined(ENOTSUP) && (ENOTSUP != EOPNOTSUPP)
    case ENOTSUP:
#endif
    case ENOTTY:
        *reason = "not_supported";
        return DIJUN_FSTRIM_ERR_NOTSUP;
    case EROFS:
        *reason = "readonly_fs";
        return DIJUN_FSTRIM_ERR_ROFS;
    case EBUSY:
        *reason = "device_busy";
        return DIJUN_FSTRIM_ERR_BUSY;
    case EPERM:
    case EACCES:
        *reason = "permission_denied";
        return DIJUN_FSTRIM_ERR_PERM;
    case EINTR:
        *reason = "interrupted";
        return DIJUN_FSTRIM_ERR_INTR;
    case EINVAL:
        *reason = "invalid_kernel_range";
        return DIJUN_FSTRIM_ERR_IO;
#ifdef EUCLEAN
    case EUCLEAN:
        *reason = "fs_corrupted";
        return DIJUN_FSTRIM_ERR_IO;
#endif
    default:
        *reason = "ioctl_failed";
        return DIJUN_FSTRIM_ERR_IO;
    }
}

/*
 * Open canonical absolute directory path component-by-component with O_NOFOLLOW.
 * Intermediate directories (including "/" when traversing to a child path) use
 * O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC so traversal requires only
 * dir:search (avoiding DAC 0111 and SELinux rootfs dir:open/read denials while
 * still rejecting symlinks at every segment). The final target directory is
 * opened with O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC for FITRIM.
 */
static int open_dir_nofollow(const char *canon_path, int *out_fd)
{
    const int leaf_flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
#ifdef O_PATH
    const int step_flags = O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
#else
    const int step_flags = leaf_flags;
#endif
    int cur_fd;
    size_t len;
    size_t i;

    *out_fd = -1;
    if (canon_path == NULL || canon_path[0] != '/') {
        return EINVAL;
    }

    len = strlen(canon_path);
    errno = 0;
    cur_fd = open("/", (len == 1U) ? leaf_flags : step_flags);
    if (cur_fd < 0) {
        return (errno != 0) ? errno : EIO;
    }

    i = 1U;
    while (i < len) {
        char seg[DIJUN_FSTRIM_NAME_MAX + 1];
        size_t start = i;
        size_t seg_len;
        bool is_leaf;
        int next_fd;

        while (i < len && canon_path[i] != '/') {
            ++i;
        }
        seg_len = i - start;
        if (seg_len == 0U || seg_len > (size_t)DIJUN_FSTRIM_NAME_MAX) {
            safe_close(&cur_fd);
            return EINVAL;
        }
        memcpy(seg, canon_path + start, seg_len);
        seg[seg_len] = '\0';

        is_leaf = (i >= len);
        errno = 0;
        next_fd = openat(cur_fd, seg, is_leaf ? leaf_flags : step_flags);
        if (next_fd < 0) {
            int saved = (errno != 0) ? errno : EIO;
            safe_close(&cur_fd);
            return saved;
        }
        safe_close(&cur_fd);
        cur_fd = next_fd;

        if (i < len && canon_path[i] == '/') {
            ++i;
        }
    }

    *out_fd = cur_fd;
    return 0;
}

enum unesc_status {
    UNESC_OK = 0,
    UNESC_TOO_LONG = 1,
    UNESC_MALFORMED = 2
};

/*
 * Unescape Linux mountinfo octal escapes (\040, \011, \012, \134).
 * Always scans the entire input span so malformed escapes past dst_cap are
 * still classified as UNESC_MALFORMED rather than UNESC_TOO_LONG.
 * Passing dst == NULL with dst_cap == 0 performs syntax-only validation.
 */
static enum unesc_status unescape_mountinfo_field(const char *src, size_t src_len,
                                                  char *dst, size_t dst_cap)
{
    size_t si = 0;
    size_t di = 0;
    bool overflow = false;

    while (si < src_len) {
        unsigned char c = (unsigned char)src[si];
        if (c == (unsigned char)'\\') {
            unsigned int val;
            if (si + 3U >= src_len ||
                !is_octal_digit((unsigned char)src[si + 1U]) ||
                !is_octal_digit((unsigned char)src[si + 2U]) ||
                !is_octal_digit((unsigned char)src[si + 3U])) {
                return UNESC_MALFORMED;
            }
            val = (unsigned int)(src[si + 1U] - '0') * 64U +
                  (unsigned int)(src[si + 2U] - '0') * 8U +
                  (unsigned int)(src[si + 3U] - '0');
            if (val == 0U || val > 255U) {
                return UNESC_MALFORMED;
            }
            c = (unsigned char)val;
            si += 4U;
        } else {
            if (c == 0U) {
                return UNESC_MALFORMED;
            }
            ++si;
        }

        if (dst != NULL) {
            if (dst_cap == 0U || di + 1U >= dst_cap) {
                overflow = true;
            } else {
                dst[di++] = (char)c;
            }
        }
    }

    if (dst != NULL && dst_cap > 0U) {
        dst[di] = '\0';
    }
    return overflow ? UNESC_TOO_LONG : UNESC_OK;
}

static bool parse_u32_span(const char *s, size_t len, unsigned int *out)
{
    uint64_t acc = 0;
    size_t i;

    if (len == 0U) {
        return false;
    }
    for (i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (!is_ascii_digit(c)) {
            return false;
        }
        acc = acc * 10ULL + (uint64_t)(c - (unsigned char)'0');
        if (acc > (uint64_t)UINT_MAX) {
            return false;
        }
    }
    *out = (unsigned int)acc;
    return true;
}

static bool parse_major_minor(const char *s, size_t len,
                              unsigned int *out_maj, unsigned int *out_min)
{
    size_t colon = len;
    size_t i;

    for (i = 0; i < len; ++i) {
        if (s[i] == ':') {
            if (colon != len) {
                return false;
            }
            colon = i;
        }
    }
    if (colon == 0U || colon == len || colon + 1U >= len) {
        return false;
    }
    return parse_u32_span(s, colon, out_maj) &&
           parse_u32_span(s + colon + 1U, len - colon - 1U, out_min);
}

/*
 * Parse comma-separated mount option list.
 * Returns false if syntax is malformed (empty list or empty token such as
 * "rw,,noatime", ",rw", or "rw,"). On valid syntax, sets *out_rw = true iff
 * exact token "rw" is present and exact token "ro" is absent.
 */
static bool parse_opts_rw(const char *s, size_t len, bool *out_rw)
{
    bool has_rw = false;
    bool has_ro = false;
    size_t i = 0;

    *out_rw = false;
    if (len == 0U) {
        return false;
    }
    while (i <= len) {
        size_t start = i;
        size_t tok_len;
        while (i < len && s[i] != ',') {
            ++i;
        }
        tok_len = i - start;
        if (tok_len == 0U) {
            return false;
        }
        if (tok_len == 2U) {
            if (s[start] == 'r' && s[start + 1U] == 'w') {
                has_rw = true;
            } else if (s[start] == 'r' && s[start + 1U] == 'o') {
                has_ro = true;
            }
        }
        if (i == len) {
            break;
        }
        ++i;
    }
    *out_rw = (has_rw && !has_ro);
    return true;
}

static bool span_has_ctrl_char(const char *s, size_t len)
{
    size_t i;
    for (i = 0; i < len; ++i) {
        unsigned char uc = (unsigned char)s[i];
        if (uc < 0x20U || uc == 0x7fU) {
            return true;
        }
    }
    return false;
}

struct span {
    const char *ptr;
    size_t len;
};

static bool next_space_token(const char *line, size_t line_len,
                             size_t *pos, struct span *tok)
{
    size_t start;

    if (*pos >= line_len) {
        return false;
    }
    /* Kernel show_mountinfo separates fields with single ASCII spaces. */
    if (line[*pos] == ' ') {
        return false;
    }
    start = *pos;
    while (*pos < line_len && line[*pos] != ' ') {
        ++(*pos);
    }
    tok->ptr = line + start;
    tok->len = *pos - start;
    if (*pos < line_len && line[*pos] == ' ') {
        ++(*pos);
    }
    return true;
}

struct mountinfo_match {
    bool found;
    bool malformed;
    bool root_is_slash;
    bool vfs_rw;
    bool sb_rw;
    unsigned int dev_major;
    unsigned int dev_minor;
    char fstype[64];
};

static void inspect_mountinfo_line(const char *line, size_t line_len,
                                   bool truncated, const char *canon_path,
                                   struct mountinfo_match *last,
                                   bool *file_corrupt)
{
    size_t pos = 0;
    struct span f_id, f_parent, f_dev, f_root, f_mp, f_vfs_opts;
    struct span tok, f_fstype, f_source, f_sb_opts, extra;
    char mp_buf[DIJUN_FSTRIM_PATH_MAX];
    char root_buf[DIJUN_FSTRIM_PATH_MAX];
    enum unesc_status mp_st;
    unsigned int id_tmp = 0;
    unsigned int parent_tmp = 0;
    unsigned int maj = 0;
    unsigned int min = 0;
    bool found_sep = false;
    bool vfs_rw = false;
    bool sb_rw = false;

    if (line_len == 0U) {
        return;
    }

    if (!next_space_token(line, line_len, &pos, &f_id) ||
        !next_space_token(line, line_len, &pos, &f_parent) ||
        !next_space_token(line, line_len, &pos, &f_dev) ||
        !next_space_token(line, line_len, &pos, &f_root) ||
        !next_space_token(line, line_len, &pos, &f_mp)) {
        if (truncated) {
            /* Cannot rule out an overlong stacked mount targeting canon_path. */
            last->found = true;
            last->malformed = true;
        } else {
            /* Valid Linux mountinfo lines never have <5 fields or double spaces. */
            *file_corrupt = true;
        }
        return;
    }

    /* Field 5 was truncated only if no terminating space fit inside line_buf. */
    if (truncated && (f_mp.ptr + f_mp.len == line + line_len)) {
        last->found = true;
        last->malformed = true;
        return;
    }

    mp_st = unescape_mountinfo_field(f_mp.ptr, f_mp.len, mp_buf, sizeof(mp_buf));
    if (mp_st == UNESC_MALFORMED) {
        *file_corrupt = true;
        return;
    }
    if (mp_st == UNESC_TOO_LONG) {
        /* Validly escaped mountpoint >= DIJUN_FSTRIM_PATH_MAX cannot match canon_path. */
        return;
    }

    if (strcmp(mp_buf, canon_path) != 0) {
        return;
    }

    /* This line targets canon_path; override any earlier match (stacked mount semantics). */
    memset(last, 0, sizeof(*last));
    last->found = true;
    last->malformed = true;

    if (truncated || span_has_ctrl_char(line, line_len)) {
        return;
    }

    if (!parse_u32_span(f_id.ptr, f_id.len, &id_tmp) ||
        !parse_u32_span(f_parent.ptr, f_parent.len, &parent_tmp) ||
        !parse_major_minor(f_dev.ptr, f_dev.len, &maj, &min)) {
        return;
    }

    if (unescape_mountinfo_field(f_root.ptr, f_root.len, root_buf, sizeof(root_buf)) != UNESC_OK) {
        return;
    }

    if (!next_space_token(line, line_len, &pos, &f_vfs_opts)) {
        return;
    }

    while (next_space_token(line, line_len, &pos, &tok)) {
        if (tok.len == 1U && tok.ptr[0] == '-') {
            found_sep = true;
            break;
        }
    }
    if (!found_sep) {
        return;
    }

    if (!next_space_token(line, line_len, &pos, &f_fstype) ||
        !next_space_token(line, line_len, &pos, &f_source) ||
        !next_space_token(line, line_len, &pos, &f_sb_opts)) {
        return;
    }

    /* Reject trailing space or unexpected extra fields after superblock options. */
    if (pos != line_len || line[line_len - 1U] == ' ' ||
        next_space_token(line, line_len, &pos, &extra)) {
        return;
    }

    if (unescape_mountinfo_field(f_fstype.ptr, f_fstype.len,
                                 last->fstype, sizeof(last->fstype)) != UNESC_OK) {
        return;
    }
    if (last->fstype[0] == '\0' || f_source.len == 0U ||
        unescape_mountinfo_field(f_source.ptr, f_source.len, NULL, 0U) != UNESC_OK) {
        return;
    }
    if (!parse_opts_rw(f_vfs_opts.ptr, f_vfs_opts.len, &vfs_rw) ||
        !parse_opts_rw(f_sb_opts.ptr, f_sb_opts.len, &sb_rw)) {
        return;
    }

    last->malformed = false;
    last->root_is_slash = (strcmp(root_buf, "/") == 0);
    last->vfs_rw = vfs_rw;
    last->sb_rw = sb_rw;
    last->dev_major = maj;
    last->dev_minor = min;
}

static enum dijun_fstrim_rc verify_mountinfo(const char *mi_path,
                                             bool require_proc_magic,
                                             const char *canon_path,
                                             dev_t target_dev,
                                             const char *expected_fs,
                                             int *out_errno,
                                             const char **out_reason)
{
    int mi_fd = -1;
    struct stat mst;
    char read_buf[4096];
    char line_buf[DIJUN_FSTRIM_LINE_MAX];
    size_t line_len = 0;
    size_t total_bytes = 0;
    bool line_truncated = false;
    bool file_corrupt = false;
    int eintr_count = 0;
    int eintr_total = 0;
    struct mountinfo_match match;
    enum dijun_fstrim_rc ret = DIJUN_FSTRIM_ERR_UNSAFE;

    memset(&match, 0, sizeof(match));
    *out_errno = 0;
    *out_reason = "mountinfo_unavailable";

    errno = 0;
    mi_fd = open(mi_path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (mi_fd < 0) {
        *out_errno = (errno != 0) ? errno : EIO;
        if (*out_errno == EPERM || *out_errno == EACCES) {
            *out_reason = "mountinfo_permission_denied";
            return DIJUN_FSTRIM_ERR_PERM;
        }
        if (*out_errno == EINTR) {
            *out_reason = "interrupted";
            return DIJUN_FSTRIM_ERR_INTR;
        }
        *out_reason = (*out_errno == ELOOP) ? "mountinfo_symlink_rejected"
                                            : "mountinfo_open_failed";
        return DIJUN_FSTRIM_ERR_UNSAFE;
    }

    errno = 0;
    if (fstat(mi_fd, &mst) != 0) {
        *out_errno = (errno != 0) ? errno : EIO;
        *out_reason = "mountinfo_stat_failed";
        goto cleanup;
    }
    if (!S_ISREG(mst.st_mode)) {
        *out_errno = EINVAL;
        *out_reason = "mountinfo_not_regular";
        goto cleanup;
    }

    if (require_proc_magic) {
        struct statfs msfs;
        errno = 0;
        if (fstatfs(mi_fd, &msfs) != 0) {
            *out_errno = (errno != 0) ? errno : EIO;
            *out_reason = "mountinfo_statfs_failed";
            goto cleanup;
        }
        if ((uint64_t)(unsigned long)msfs.f_type != DIJUN_PROC_SUPER_MAGIC) {
            *out_errno = EINVAL;
            *out_reason = "mountinfo_not_procfs";
            goto cleanup;
        }
    }

    for (;;) {
        ssize_t n;
        size_t i;

        errno = 0;
        n = read(mi_fd, read_buf, sizeof(read_buf));
        if (n < 0) {
            int err = (errno != 0) ? errno : EIO;
            if (err == EINTR) {
                ++eintr_count;
                ++eintr_total;
                if (eintr_count <= DIJUN_FSTRIM_MAX_EINTR_READ &&
                    eintr_total <= DIJUN_FSTRIM_MAX_EINTR_TOTAL) {
                    continue;
                }
                *out_errno = EINTR;
                *out_reason = "interrupted";
                ret = DIJUN_FSTRIM_ERR_INTR;
                goto cleanup;
            }
            *out_errno = err;
            *out_reason = "mountinfo_read_failed";
            goto cleanup;
        }
        if (n == 0) {
            break;
        }

        eintr_count = 0;
        if ((size_t)n > (size_t)DIJUN_FSTRIM_MOUNTINFO_MAX_BYTES - total_bytes) {
            *out_errno = EFBIG;
            *out_reason = "mountinfo_too_large";
            goto cleanup;
        }
        total_bytes += (size_t)n;

        for (i = 0; i < (size_t)n; ++i) {
            char ch = read_buf[i];
            if (ch == '\0') {
                *out_errno = EINVAL;
                *out_reason = "mountinfo_malformed";
                ret = DIJUN_FSTRIM_ERR_UNSAFE;
                goto cleanup;
            }
            if (ch == '\n') {
                inspect_mountinfo_line(line_buf, line_len, line_truncated,
                                       canon_path, &match, &file_corrupt);
                if (file_corrupt) {
                    *out_errno = EINVAL;
                    *out_reason = "mountinfo_malformed";
                    ret = DIJUN_FSTRIM_ERR_UNSAFE;
                    goto cleanup;
                }
                line_len = 0;
                line_truncated = false;
            } else if (!line_truncated) {
                if (line_len < sizeof(line_buf)) {
                    line_buf[line_len++] = ch;
                } else {
                    line_truncated = true;
                }
            }
        }
    }

    if (line_len > 0U || line_truncated) {
        inspect_mountinfo_line(line_buf, line_len, line_truncated,
                               canon_path, &match, &file_corrupt);
    }

    if (file_corrupt) {
        *out_errno = EINVAL;
        *out_reason = "mountinfo_malformed";
        ret = DIJUN_FSTRIM_ERR_UNSAFE;
        goto cleanup;
    }

    if (!match.found) {
        *out_errno = EINVAL;
        *out_reason = "not_mountpoint";
        ret = DIJUN_FSTRIM_ERR_UNSAFE;
        goto cleanup;
    }
    if (match.malformed) {
        *out_errno = EINVAL;
        *out_reason = "mountinfo_malformed";
        ret = DIJUN_FSTRIM_ERR_UNSAFE;
        goto cleanup;
    }
    if (!match.root_is_slash) {
        *out_errno = EINVAL;
        *out_reason = "bind_subroot_rejected";
        ret = DIJUN_FSTRIM_ERR_UNSAFE;
        goto cleanup;
    }
    if (match.dev_major != major(target_dev) || match.dev_minor != minor(target_dev)) {
        *out_errno = EINVAL;
        *out_reason = "dev_mismatch";
        ret = DIJUN_FSTRIM_ERR_UNSAFE;
        goto cleanup;
    }
    if (strcmp(match.fstype, expected_fs) != 0) {
        *out_errno = EINVAL;
        *out_reason = "fstype_mismatch";
        ret = DIJUN_FSTRIM_ERR_UNSAFE;
        goto cleanup;
    }
    if (!match.vfs_rw || !match.sb_rw) {
        *out_errno = EROFS;
        *out_reason = "readonly_mount";
        ret = DIJUN_FSTRIM_ERR_ROFS;
        goto cleanup;
    }

    *out_errno = 0;
    *out_reason = "ok";
    ret = DIJUN_FSTRIM_OK;

cleanup:
    safe_close(&mi_fd);
    return ret;
}

enum dijun_fstrim_rc dijun_fstrim_exec(const struct dijun_fstrim_opts *opts,
                                       const struct dijun_fstrim_config *cfg,
                                       struct dijun_fstrim_result *res)
{
    int dir_fd = -1;
    int rc_int;
    uint64_t start = 0;
    uint64_t req_len = 0;
    uint64_t minlen = 0;
    uint64_t ftype = 0;
    const char *fs_name = NULL;
    const char *reason = NULL;
    const char *mi_path = k_default_mountinfo_path;
    bool require_proc_magic = true;
    struct stat st;
    struct statfs sfs;
    struct fstrim_range range;
    struct dijun_fstrim_result local_res;

    if (res == NULL) {
        res = &local_res;
    }
    memset(res, 0, sizeof(*res));
    res->rc = DIJUN_FSTRIM_ERR_USAGE;
    res->reason = "invalid_argument";
    res->fs_name = "unknown";

    if (opts == NULL || opts->raw_path == NULL) {
        res->saved_errno = EINVAL;
        res->reason = "missing_mountpoint";
        return res->rc;
    }

    rc_int = dijun_fstrim_compute_range(opts, &start, &req_len, &minlen, &reason);
    if (rc_int != 0) {
        res->saved_errno = -rc_int;
        res->reason = reason;
        res->rc = DIJUN_FSTRIM_ERR_USAGE;
        return res->rc;
    }
    res->start = start;
    res->req_len = req_len;
    res->minlen = minlen;

    rc_int = dijun_fstrim_canonicalize_path(opts->raw_path,
                                            res->canon_path,
                                            sizeof(res->canon_path));
    if (rc_int != 0) {
        res->saved_errno = -rc_int;
        res->reason = (rc_int == -ENAMETOOLONG) ? "path_too_long" : "invalid_path";
        res->rc = DIJUN_FSTRIM_ERR_USAGE;
        return res->rc;
    }

    if (!is_path_allowlisted(res->canon_path, cfg)) {
        res->saved_errno = EACCES;
        res->reason = "path_not_allowlisted";
        res->rc = DIJUN_FSTRIM_ERR_UNSAFE;
        return res->rc;
    }

    rc_int = open_dir_nofollow(res->canon_path, &dir_fd);
    if (rc_int != 0) {
        res->saved_errno = rc_int;
        res->rc = map_open_errno(rc_int, &res->reason);
        goto cleanup;
    }

    errno = 0;
    if (fstat(dir_fd, &st) != 0) {
        res->saved_errno = (errno != 0) ? errno : EIO;
        res->reason = "fstat_failed";
        res->rc = DIJUN_FSTRIM_ERR_IO;
        goto cleanup;
    }
    if (!S_ISDIR(st.st_mode)) {
        res->saved_errno = ENOTDIR;
        res->reason = "not_directory";
        res->rc = DIJUN_FSTRIM_ERR_UNSAFE;
        goto cleanup;
    }
    if (major(st.st_dev) == 0U) {
        /* Reject UNNAMED_MAJOR (0:X) anonymous / pseudo / FUSE mounts. */
        res->saved_errno = EINVAL;
        res->reason = "anon_device_rejected";
        res->rc = DIJUN_FSTRIM_ERR_UNSAFE;
        goto cleanup;
    }

    errno = 0;
    if (fstatfs(dir_fd, &sfs) != 0) {
        res->saved_errno = (errno != 0) ? errno : EIO;
        res->reason = "fstatfs_failed";
        res->rc = DIJUN_FSTRIM_ERR_IO;
        goto cleanup;
    }

    ftype = (uint64_t)(unsigned long)sfs.f_type;
    fs_name = dijun_fstrim_fs_name_for_magic(ftype);
    if (fs_name == NULL) {
        res->saved_errno = EOPNOTSUPP;
        res->reason = "unsupported_fs";
        res->rc = DIJUN_FSTRIM_ERR_UNSAFE;
        goto cleanup;
    }
    res->fs_name = fs_name;

    if (((uint64_t)(unsigned long)sfs.f_flags & DIJUN_ST_RDONLY_FLAG) != 0ULL) {
        res->saved_errno = EROFS;
        res->reason = "readonly_fs";
        res->rc = DIJUN_FSTRIM_ERR_ROFS;
        goto cleanup;
    }

    if (cfg != NULL && cfg->mountinfo_path != NULL) {
        mi_path = cfg->mountinfo_path;
        require_proc_magic = false;
    }

    res->rc = verify_mountinfo(mi_path, require_proc_magic,
                               res->canon_path, st.st_dev, fs_name,
                               &res->saved_errno, &res->reason);
    if (res->rc != DIJUN_FSTRIM_OK) {
        goto cleanup;
    }

    /*
     * Linux 6.18 f2fs_ioc_fitrim() (fs/f2fs/file.c:2648) narrows range.minlen
     * via max_t(unsigned int, range.minlen, ...). Reject > UINT32_MAX on
     * F2FS/HMFS to prevent silent truncation to a smaller threshold (e.g. 0).
     */
    if ((ftype == DIJUN_F2FS_SUPER_MAGIC || ftype == DIJUN_HMFS_SUPER_MAGIC) &&
        minlen > (uint64_t)UINT32_MAX) {
        res->saved_errno = EINVAL;
        res->reason = "minlen_exceeds_u32";
        res->rc = DIJUN_FSTRIM_ERR_USAGE;
        goto cleanup;
    }

    memset(&range, 0, sizeof(range));
    range.start = start;
    range.len = req_len;
    range.minlen = minlen;

    errno = 0;
#if defined(__OHOS__) || !defined(__GLIBC__)
    rc_int = ioctl(dir_fd, (int)(unsigned int)FITRIM, &range);
#else
    rc_int = ioctl(dir_fd, (unsigned long)FITRIM, &range);
#endif
    if (rc_int != 0) {
        res->saved_errno = (errno != 0) ? errno : EIO;
        res->rc = map_ioctl_errno(res->saved_errno, &res->reason);
        goto cleanup;
    }

    res->trimmed = (uint64_t)range.len;
    res->saved_errno = 0;
    res->reason = "ok";
    res->rc = DIJUN_FSTRIM_OK;

cleanup:
    safe_close(&dir_fd);
    return res->rc;
}

static void print_usage(FILE *fp)
{
    if (fp == NULL) {
        return;
    }
    (void)fprintf(fp,
        "Usage: dijun_fstrim [-o offset] [-l length] [-m minlen] [-v] [-h] [-V] [--] <mountpoint>\n"
        "Allowed mountpoints: /data, /metadata (rw local f2fs/ext4/hmfs only)\n"
        "Size suffixes (base 1024): K/M/G/T, k/m/g/t, KiB/MiB/GiB/TiB\n");
}

static void format_safe_path_token(const char *src, char *dst, size_t dst_cap)
{
    static const char k_hex[] = "0123456789abcdef";
    size_t si = 0;
    size_t di = 0;

    if (dst_cap == 0U) {
        return;
    }
    if (src == NULL || src[0] == '\0') {
        (void)snprintf(dst, dst_cap, "<invalid>");
        return;
    }

    while (src[si] != '\0') {
        unsigned char c = (unsigned char)src[si++];
        bool safe = ((c >= (unsigned char)'A' && c <= (unsigned char)'Z') ||
                     (c >= (unsigned char)'a' && c <= (unsigned char)'z') ||
                     (c >= (unsigned char)'0' && c <= (unsigned char)'9') ||
                     c == (unsigned char)'/' || c == (unsigned char)'.' ||
                     c == (unsigned char)'_' || c == (unsigned char)'-');
        if (safe) {
            if (di + 1U >= dst_cap) {
                break;
            }
            dst[di++] = (char)c;
        } else {
            if (di + 4U >= dst_cap) {
                break;
            }
            dst[di++] = '\\';
            dst[di++] = 'x';
            dst[di++] = k_hex[(c >> 4U) & 0x0FU];
            dst[di++] = k_hex[c & 0x0FU];
        }
    }
    dst[di] = '\0';
}

int dijun_fstrim_main_run(int argc, char *const argv[],
                          const struct dijun_fstrim_config *cfg,
                          FILE *out_fp, FILE *err_fp)
{
    struct dijun_fstrim_opts opts;
    struct dijun_fstrim_result res;
    char safe_path[DIJUN_FSTRIM_PATH_MAX];
    const char *parse_reason = NULL;
    int prc;

    if (out_fp == NULL) {
        out_fp = stdout;
    }
    if (err_fp == NULL) {
        err_fp = stderr;
    }

    prc = dijun_fstrim_parse_argv(argc, argv, &opts, &parse_reason);
    if (prc != 0) {
        (void)fprintf(err_fp,
            "dijun_fstrim: status=error rc=%d reason=%s errno=%s path=<invalid> trimmed=0\n",
            (int)DIJUN_FSTRIM_ERR_USAGE,
            (parse_reason != NULL) ? parse_reason : "invalid_argument",
            dijun_fstrim_errno_name(-prc));
        return (int)DIJUN_FSTRIM_ERR_USAGE;
    }

    if (opts.show_help) {
        print_usage(out_fp);
        return (int)DIJUN_FSTRIM_OK;
    }
    if (opts.show_version) {
        (void)fprintf(out_fp, "dijun_fstrim %s\n", DIJUN_FSTRIM_VERSION);
        return (int)DIJUN_FSTRIM_OK;
    }

    (void)dijun_fstrim_exec(&opts, cfg, &res);
    format_safe_path_token(res.canon_path, safe_path, sizeof(safe_path));
    if (res.rc == DIJUN_FSTRIM_OK) {
        if (opts.verbose) {
            (void)fprintf(out_fp,
                "dijun_fstrim: status=ok path=%s fs=%s start=%llu req_len=%llu minlen=%llu trimmed=%llu\n",
                safe_path,
                res.fs_name,
                (unsigned long long)res.start,
                (unsigned long long)res.req_len,
                (unsigned long long)res.minlen,
                (unsigned long long)res.trimmed);
        } else {
            (void)fprintf(out_fp,
                "dijun_fstrim: status=ok path=%s fs=%s trimmed=%llu\n",
                safe_path,
                res.fs_name,
                (unsigned long long)res.trimmed);
        }
        return (int)DIJUN_FSTRIM_OK;
    }

    (void)fprintf(err_fp,
        "dijun_fstrim: status=error rc=%d reason=%s errno=%s path=%s trimmed=0\n",
        (int)res.rc,
        (res.reason != NULL) ? res.reason : "error",
        dijun_fstrim_errno_name(res.saved_errno),
        safe_path);
    return (int)res.rc;
}
