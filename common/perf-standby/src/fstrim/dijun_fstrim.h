/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * dijun_fstrim.h - Hardened minimal FITRIM helper for HarmonyOS NEXT (dijun)
 *
 * Replaces missing toybox `fstrim` applet on .115 system_b during screen-off
 * F2FS idle maintenance (dijun_opt4_v331_tune_ae.sh).
 *
 * Design invariants:
 *   - Zero heap allocation (fixed stack buffers only)
 *   - Zero global mutable state (re-entrant / TSan-safe)
 *   - Zero subprocess / shell invocation
 *   - Absolute canonical paths only; component-by-component openat(O_NOFOLLOW)
 *   - Strict mountpoint allowlist + /proc/self/mountinfo + fstatfs cross-check
 */
#ifndef DIJUN_FSTRIM_H
#define DIJUN_FSTRIM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_FSTRIM_VERSION "1.0.0-post-r3"

enum {
    DIJUN_FSTRIM_PATH_MAX = 1024,
    DIJUN_FSTRIM_NAME_MAX = 255,
    DIJUN_FSTRIM_MAX_SEGS = 32,
    DIJUN_FSTRIM_LINE_MAX = 4096,
    DIJUN_FSTRIM_MOUNTINFO_MAX_BYTES = 2 * 1024 * 1024,
    DIJUN_FSTRIM_MAX_EINTR_READ = 3,
    DIJUN_FSTRIM_MAX_EINTR_TOTAL = 16
};

/*
 * Verified filesystem superblock magic numbers:
 *   - F2FS_SUPER_MAGIC (0xF2F52010): linux/include/uapi/linux/magic.h (6.18.32)
 *   - EXT4_SUPER_MAGIC (0xEF53):     linux/include/uapi/linux/magic.h (6.18.32)
 *   - HMFS_SUPER_MAGIC (0xFEF52024): HarmonyOS f2fs-tools hmfs_tools.h &
 *     libfuse fusermount.c (note: dijun 6.18.32 kernel mounts /data as F2FS
 *     with CONFIG_F2FS_HMFS_IOCTL_COMPAT=y and has no separate HMFS driver).
 *   - PROC_SUPER_MAGIC (0x9FA0):     linux/include/uapi/linux/magic.h (6.18.32)
 */
#define DIJUN_F2FS_SUPER_MAGIC 0xF2F52010ULL
#define DIJUN_EXT4_SUPER_MAGIC 0x0000EF53ULL
#define DIJUN_HMFS_SUPER_MAGIC 0xFEF52024ULL
#define DIJUN_PROC_SUPER_MAGIC 0x00009FA0ULL

/* Linux VFS statfs.f_flags read-only mount bit (matches ST_RDONLY / MNT_RDONLY). */
#define DIJUN_ST_RDONLY_FLAG 0x0001ULL

/* Explicit process exit codes (0..9, unambiguous machine handling). */
enum dijun_fstrim_rc {
    DIJUN_FSTRIM_OK         = 0, /* FITRIM completed successfully */
    DIJUN_FSTRIM_ERR_IO     = 1, /* Kernel EINVAL/EIO/EFAULT or generic runtime error */
    DIJUN_FSTRIM_ERR_USAGE  = 2, /* Invalid CLI args, path syntax, numeric/range overflow */
    DIJUN_FSTRIM_ERR_UNSAFE = 3, /* Non-allowlisted path, symlink, non-dir, bad fs/mountinfo */
    DIJUN_FSTRIM_ERR_NOTSUP = 4, /* EOPNOTSUPP / ENOTTY */
    DIJUN_FSTRIM_ERR_ROFS   = 5, /* EROFS / ST_RDONLY / read-only mountinfo entry */
    DIJUN_FSTRIM_ERR_BUSY   = 6, /* EBUSY */
    DIJUN_FSTRIM_ERR_PERM   = 7, /* EPERM / EACCES */
    DIJUN_FSTRIM_ERR_INTR   = 8, /* EINTR */
    DIJUN_FSTRIM_ERR_NOENT  = 9  /* ENOENT */
};

struct dijun_fstrim_opts {
    const char *raw_path;
    uint64_t offset;
    uint64_t length;
    uint64_t minlen;
    bool has_offset;
    bool has_length;
    bool has_minlen;
    bool verbose;
    bool show_help;
    bool show_version;
};

/*
 * Optional dependency-injection config for deterministic offline unit tests.
 * Production CLI always passes NULL (strict default allowlist and
 * /proc/self/mountinfo with PROC_SUPER_MAGIC verification).
 */
struct dijun_fstrim_config {
    const char *mountinfo_path;          /* NULL -> "/proc/self/mountinfo" */
    const char *const *allowed_paths;    /* NULL -> {"/data", "/metadata"} */
    size_t allowed_count;                /* Ignored when allowed_paths == NULL */
};

struct dijun_fstrim_result {
    enum dijun_fstrim_rc rc;
    int saved_errno;
    const char *reason;
    const char *fs_name;
    char canon_path[DIJUN_FSTRIM_PATH_MAX];
    uint64_t start;
    uint64_t req_len;
    uint64_t minlen;
    uint64_t trimmed;
};

/* Parse strict unsigned decimal integer with optional IEC suffix (K/M/G/T, KiB/MiB/GiB/TiB). */
int dijun_fstrim_parse_size(const char *str, uint64_t *out);

/* Validate and canonicalize an absolute mountpoint path (rejects control chars, //, ., ..). */
int dijun_fstrim_canonicalize_path(const char *raw, char *out, size_t out_cap);

/* Re-entrant CLI argument parser (does not use global getopt state). */
int dijun_fstrim_parse_argv(int argc, char *const argv[],
                            struct dijun_fstrim_opts *opts,
                            const char **err_reason);

/* Compute validated non-wrapping FITRIM range parameters. */
int dijun_fstrim_compute_range(const struct dijun_fstrim_opts *opts,
                               uint64_t *out_start,
                               uint64_t *out_len,
                               uint64_t *out_minlen,
                               const char **err_reason);

/* Return canonical filesystem name for allowlisted magic, or NULL if unsupported. */
const char *dijun_fstrim_fs_name_for_magic(uint64_t magic);

/* Execute hardened FITRIM flow (always closes all opened FDs before returning). */
enum dijun_fstrim_rc dijun_fstrim_exec(const struct dijun_fstrim_opts *opts,
                                       const struct dijun_fstrim_config *cfg,
                                       struct dijun_fstrim_result *res);

/* Full CLI entrypoint helper writing machine-readable single-line output. */
int dijun_fstrim_main_run(int argc, char *const argv[],
                          const struct dijun_fstrim_config *cfg,
                          FILE *out_fp, FILE *err_fp);

/* Format errno number to stable uppercase token (e.g. "EOPNOTSUPP", "NONE"). */
const char *dijun_fstrim_errno_name(int errnum);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_FSTRIM_H */
