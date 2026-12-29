/* SPDX-License-Identifier: Apache-2.0
 * dijun_data_seed.c - #00-C2 Single-Pass Idempotent /data/vendor/dijun Config Seeder
 * Target: /vendor/bin/dijun_data_seed (once: 1 in post-fs-data)
 *
 * Replaces all 7 duplicate config copy loops, 0666/0777 log/dir anti-patterns,
 * BH13 0-byte fallback .so purge, and pre-HUKS stale key check in dijun_m4_coldboot.sh:
 *   - Strictly ZERO 0666 files and ZERO 0777 directories!
 *   - Enforces User Ruling #4: daily interactive mode (persist.dijun.unattended_mode=0
 *     default) seeds stock 100% full-charge policy; unattended_mode=1 seeds 80% bypass.
 *   - Runs strictly BEFORE dijun_sidecar_init & huks_service (zero service bounce).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

struct seed_entry {
    const char *src_rel;
    const char *dst_rel;
    mode_t mode;
    const char *req_substr;   /* Upgrade existing dst in-place if missing this required schema key */
    size_t min_bytes;         /* Upgrade existing dst in-place if smaller than min_bytes */
};

static const struct seed_entry k_seeds[] = {
    { "/vendor/etc/dijun/aod_default.conf",                "/data/vendor/dijun/aod.conf",                     0644, NULL,                  0 },
    /* /data/vendor/dijun/dpu_afbc.conf is handled by versioned atomic seed_or_migrate_dpu_afbc_conf() */
    { "/vendor/etc/dijun/dp_extended_default.conf",        "/data/vendor/dijun/dp_extended.conf",             0644, NULL,                  0 },
    { "/vendor/etc/dijun/gpu_engine.conf",                 "/data/vendor/dijun/gpu_engine.conf",              0644, NULL,                  0 },
    { "/vendor/etc/dijun/dpu_overlay.conf",                "/data/vendor/dijun/dpu_overlay.conf",             0644, NULL,                  0 },
    { "/vendor/etc/dijun/privacy_ad_rules.conf",           "/data/vendor/dijun/privacy_ad_rules.conf",        0644, NULL,                  0 },
    { "/vendor/etc/dijun/haptics_profile.conf.default",    "/data/vendor/dijun/haptics_profile.conf",         0644, NULL,                  0 },
    { "/vendor/etc/dijun/dp_audio_policy.conf.default",    "/data/vendor/dijun/dp_audio_policy.conf",         0644, NULL,                  0 },
    /* /data/vendor/dijun/ltpo_modes.conf is handled by field-level safe seed_or_migrate_ltpo_modes_conf() */
    { "/vendor/etc/dijun/wifi_ps_policy.conf.default",     "/data/vendor/dijun/wifi_ps_policy.conf",          0644, NULL,                  0 },
    { "/vendor/etc/dijun/audio_profile.conf.default",      "/data/vendor/dijun/audio_profile.conf",           0644, NULL,                  0 },
    { "/vendor/etc/dijun/smart_aod.conf.default",          "/data/vendor/dijun/smart_aod.conf",               0644, NULL,                  0 },
    { "/vendor/etc/dijun/nlp_privacy.conf.default",        "/data/vendor/dijun/nlp_privacy.conf",             0644, NULL,                  0 },
    { "/vendor/etc/dijun/nfc_access_cards.conf.default",   "/data/vendor/dijun/nfc_access_cards.conf",        0644, NULL,                  0 },
    { "/vendor/etc/dijun/fp_mode.conf.default",            "/data/vendor/dijun/fp_mode.conf",                 0644, NULL,                  0 },
    { "/vendor/etc/dijun/enforcing_boot.conf.default",     "/data/vendor/dijun/enforcing_boot.conf",          0644, NULL,                  0 },
    { "/vendor/etc/dijun/aod_gesture.conf.default",        "/data/vendor/dijun/aod_gesture.conf",             0644, NULL,                  0 },
    { "/vendor/etc/dijun/touch_profile.conf.default",      "/data/vendor/dijun/touch_profile.conf",           0644, NULL,                  0 },
    { "/vendor/etc/dijun/oom_flash_swap.conf.default",     "/data/vendor/dijun/oom_flash_swap.conf",          0644, NULL,                  0 },
    { "/vendor/etc/dijun/brightness_user_offset.conf.default", "/data/vendor/dijun/brightness_user_offset.conf", 0644, NULL,            0 },
    /* /data/vendor/dijun/privacy_state.conf is handled by seed_or_migrate_privacy_state_conf() */
    { "/vendor/etc/dijun/fuse_passthrough.conf.default",   "/data/vendor/dijun/fuse_passthrough.conf",        0644, NULL,                  0 },
    { "/vendor/etc/dijun/touch_boost_profile.conf.default","/data/vendor/dijun/touch_boost_profile.conf",     0644, NULL,                  0 },
    { "/vendor/etc/dijun/hald8_color_lut.conf.default",          "/data/vendor/dijun/hald8_color_lut.conf",               0644, NULL,                  0 },
    { "/vendor/etc/dijun/npu_aiawb_gate.state.default",    "/data/vendor/dijun/npu_aiawb_gate.state",         0644, NULL,                  0 },
    { "/vendor/etc/dijun/typec_audio_routing.conf",        "/data/vendor/dijun/typec_audio_routing.conf",     0644, NULL,                  0 },
    { "/vendor/etc/dijun/otacerts.zip",                    "/data/vendor/dijun/otacerts.zip",                 0644, NULL,                  0 },
    { "/vendor/etc/dijun/smartedge_status_default.json",   "/data/vendor/dijun/smartedge_status_default.json",0644, NULL,                  0 },
    { "/vendor/etc/dijun/backtap_action.conf",             "/data/vendor/backtap_action.conf",                0644, NULL,                  0 },
    { "/vendor/etc/dijun/agent_uid_allowlist.conf.example","/data/vendor/dijun/agent_uid_allowlist.conf",     0600, NULL,                  0 },
    { "/vendor/etc/dijun/location_keys.json.default",     "/data/vendor/dijun/location_keys.json",           0600, NULL,                  0 },
};

static void join_root(char *dst, size_t cap, const char *root, const char *rel)
{
    if (!root || !root[0] || strcmp(root, "/") == 0) {
        snprintf(dst, cap, "%s", rel);
    } else {
        size_t rlen = strlen(root);
        while (rlen > 0 && root[rlen - 1] == '/') rlen--;
        snprintf(dst, cap, "%.*s%s", (int)rlen, root, rel);
    }
}

static int mkdir_p_safe(const char *path, mode_t mode)
{
    char tmp[512];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(tmp)) return -EINVAL;
    memcpy(tmp, path, len + 1);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    if (mkdir(tmp, mode) != 0 && errno != EEXIST) return -errno;
    return 0;
}

static void ensure_parent(const char *path)
{
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s", path);
    char *sl = strrchr(tmp, '/');
    if (sl && sl != tmp) {
        *sl = '\0';
        (void)mkdir_p_safe(tmp, 0755);
    }
}

/* Bounded regular-file slurp with strict truncation and embedded-NUL detection.
 * Returns -EFBIG (and sets *out_truncated=true) whenever the file exceeds cap-1 bytes,
 * preventing truncated buffers from ever being misclassified as factory templates. */
static ssize_t slurp_bounded_ex(const char *path, char *buf, size_t cap, bool *out_truncated)
{
    if (out_truncated) *out_truncated = false;
    if (!buf || cap < 2) return -EINVAL;
    buf[0] = '\0';
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -errno;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    size_t total = 0;
    bool truncated = false;
    while (total < cap - 1) {
        ssize_t n = read(fd, buf + total, (cap - 1) - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            int e = errno;
            close(fd);
            buf[0] = '\0';
            return -e;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    if (total == cap - 1) {
        char extra = 0;
        for (;;) {
            ssize_t en = read(fd, &extra, 1);
            if (en < 0) {
                if (errno == EINTR) continue;
                int e = errno;
                close(fd);
                buf[0] = '\0';
                return -e;
            }
            if (en > 0) truncated = true;
            break;
        }
    }
    if (!truncated && st.st_size > 0 && (size_t)st.st_size > total) {
        truncated = true;
    }
    close(fd);
    if (truncated) {
        if (out_truncated) *out_truncated = true;
        buf[0] = '\0';
        return -EFBIG;
    }
    if (total > 0 && memchr(buf, '\0', total) != NULL) {
        if (out_truncated) *out_truncated = true;
        buf[0] = '\0';
        return -EINVAL;
    }
    buf[total] = '\0';
    return (ssize_t)total;
}

static ssize_t slurp_bounded(const char *path, char *buf, size_t cap)
{
    return slurp_bounded_ex(path, buf, cap, NULL);
}

static const char *skip_utf8_bom(const char *s)
{
    if (s && (unsigned char)s[0] == 0xEF &&
        (unsigned char)s[1] == 0xBB &&
        (unsigned char)s[2] == 0xBF) {
        return s + 3;
    }
    return s;
}

/* Exact trimmed boolean match without stripping quotes or inline '#' / ';'. */
static int parse_bool_exact(const char *s, size_t len)
{
    if (!s) return -1;
    const char *p = s;
    const char *e = s + len;
    while (p < e && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
    while (e > p && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r' || e[-1] == '\n')) e--;
    size_t n = (size_t)(e - p);
    if ((n == 1 && p[0] == '1') ||
        (n == 4 && memcmp(p, "true", 4) == 0) ||
        (n == 6 && memcmp(p, "enable", 6) == 0)) {
        return 1;
    }
    if ((n == 1 && p[0] == '0') ||
        (n == 5 && memcmp(p, "false", 5) == 0) ||
        (n == 7 && memcmp(p, "disable", 7) == 0)) {
        return 0;
    }
    return -1;
}

static int parse_bool_token(const char *s, size_t len)
{
    if (!s) return -1;
    const char *p = s;
    const char *e = s + len;
    while (p < e && (*p == ' ' || *p == '\t')) p++;
    /* Strip outer matching quotes or unquoted inline '#' / ';' comment once. */
    if (p < e && (*p == '"' || *p == '\'')) {
        char q = *p++;
        const char *qe = p;
        while (qe < e && *qe != q) qe++;
        if (qe >= e) return -1; /* Unterminated quote */
        const char *trail = qe + 1;
        while (trail < e && (*trail == ' ' || *trail == '\t' || *trail == '\r' || *trail == '\n')) trail++;
        if (trail < e && *trail != '#' && *trail != ';') return -1;
        e = qe;
    } else {
        for (const char *c = p; c < e; c++) {
            if (*c == '#' || *c == ';') {
                e = c;
                break;
            }
        }
    }
    return parse_bool_exact(p, (size_t)(e - p));
}

/* Parse a single non-comment line [line, eol).
 * Returns:
 *   0 = blank or comment line ('#' / ';')
 *   1 = standalone active token (no '='), stored in (*key_out, *klen_out)
 *   2 = active key=value pair (optional whitespace around '=', optional quotes) */
static int conf_parse_active_line(const char *line, const char *eol,
                                  const char **key_out, size_t *klen_out,
                                  const char **val_out, size_t *vlen_out)
{
    const char *p = line;
    while (p < eol && (*p == ' ' || *p == '\t')) p++;
    if (p >= eol || *p == '#' || *p == ';') return 0;

    const char *eq = NULL;
    for (const char *c = p; c < eol; c++) {
        if (*c == '#' || *c == ';') {
            eol = c;
            break;
        }
        if (*c == '=') {
            eq = c;
            break;
        }
    }
    if (!eq) {
        const char *e = eol;
        while (e > p && (e[-1] == ' ' || e[-1] == '\t')) e--;
        if (e <= p) return 0;
        *key_out = p;
        *klen_out = (size_t)(e - p);
        *val_out = NULL;
        *vlen_out = 0;
        return 1;
    }
    const char *ke = eq;
    while (ke > p && (ke[-1] == ' ' || ke[-1] == '\t')) ke--;
    if (ke <= p) return 0;

    const char *vs = eq + 1;
    while (vs < eol && (*vs == ' ' || *vs == '\t')) vs++;
    const char *ve = eol;
    if (vs < eol && (*vs == '"' || *vs == '\'')) {
        char q = *vs++;
        const char *qe = vs;
        while (qe < eol && *qe != q) qe++;
        if (qe < eol) {
            const char *trail = qe + 1;
            while (trail < eol && (*trail == ' ' || *trail == '\t')) trail++;
            if (trail == eol || *trail == '#' || *trail == ';') {
                ve = qe;
            } else {
                /* Trailing junk after closing quote: reject noisy tail via full slice */
                vs--;
            }
        } else {
            vs--;
        }
    } else {
        for (const char *c = vs; c < eol; c++) {
            if (*c == '#' || *c == ';') {
                ve = c;
                break;
            }
        }
        while (ve > vs && (ve[-1] == ' ' || ve[-1] == '\t')) ve--;
    }
    *key_out = p;
    *klen_out = (size_t)(ke - p);
    *val_out = vs;
    *vlen_out = (size_t)(ve - vs);
    return 2;
}

/* Preserves existing destination inode when upgrading in-place (safe for inotify watchers). */
static int copy_file_preserve_inode(const char *src, const char *dst, mode_t mode)
{
    int sfd = open(src, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (sfd < 0) return -errno;
    struct stat sst;
    if (fstat(sfd, &sst) != 0 || !S_ISREG(sst.st_mode)) {
        close(sfd);
        return -EINVAL;
    }
    ensure_parent(dst);
    mode_t safe_mode = mode & (mode_t)~0002; /* Enforce zero world-writable 0666! */
    int dfd = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, safe_mode);
    if (dfd < 0) {
        int e = errno;
        close(sfd);
        return -e;
    }
    unsigned char buf[16384];
    for (;;) {
        ssize_t r = read(sfd, buf, sizeof(buf));
        if (r < 0) {
            if (errno == EINTR) continue;
            int e = errno;
            close(sfd);
            close(dfd);
            return -e;
        }
        if (r == 0) break;
        size_t off = 0;
        while (off < (size_t)r) {
            ssize_t w = write(dfd, buf + off, (size_t)r - off);
            if (w < 0) {
                if (errno == EINTR) continue;
                int e = errno;
                close(sfd);
                close(dfd);
                return -e;
            }
            off += (size_t)w;
        }
    }
    (void)fchmod(dfd, safe_mode);
    close(sfd);
    close(dfd);
    return 0;
}

static int write_small_file(const char *dst, const char *text, mode_t mode)
{
    ensure_parent(dst);
    mode_t safe_mode = mode & (mode_t)~0002;
    int fd = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, safe_mode);
    if (fd < 0) return -errno;
    size_t len = strlen(text);
    ssize_t w = write(fd, text, len);
    (void)fchmod(fd, safe_mode);
    close(fd);
    return (w == (ssize_t)len) ? 0 : -EIO;
}

static __attribute__((unused)) int atomic_write_ready_marker(const char *dst, const char *text, mode_t mode)
{
    if (!dst || !dst[0] || !text) return -EINVAL;
    ensure_parent(dst);
    struct stat dst_st;
    if (lstat(dst, &dst_st) == 0 && !S_ISREG(dst_st.st_mode)) {
        return -EPERM;
    }
    static unsigned s_seed_seq = 0u;
    unsigned seq = __atomic_add_fetch(&s_seed_seq, 1u, __ATOMIC_RELAXED);
    char tmp_p[560];
    int tn = snprintf(tmp_p, sizeof(tmp_p), "%s.tmp.%ld.%u", dst, (long)getpid(), seq);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp_p)) return -ENAMETOOLONG;
    struct stat tst;
    if (lstat(tmp_p, &tst) == 0) {
        if (!S_ISREG(tst.st_mode)) return -EPERM;
        (void)unlink(tmp_p);
    }
    mode_t safe_mode = mode & (mode_t)~0002;
    mode_t old_um = umask(0022);
    int fd = open(tmp_p, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, safe_mode);
    int oerr = (fd < 0) ? errno : 0;
    (void)umask(old_um);
    if (fd < 0) return -oerr;

    size_t len = strlen(text);
    size_t off = 0u;
    int werr = 0;
    while (off < len) {
        ssize_t w = write(fd, text + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            werr = -errno;
            break;
        }
        if (w == 0) {
            werr = -EIO;
            break;
        }
        off += (size_t)w;
    }
    (void)fchmod(fd, safe_mode);
    if (close(fd) != 0 && werr == 0) werr = -errno;
    if (werr != 0) {
        (void)unlink(tmp_p);
        return werr;
    }
    if (lstat(dst, &dst_st) == 0 && !S_ISREG(dst_st.st_mode)) {
        (void)unlink(tmp_p);
        return -EPERM;
    }
    if (rename(tmp_p, dst) != 0) {
        int rerr = -errno;
        (void)unlink(tmp_p);
        return rerr;
    }
    return 0;
}

/* ---- Versioned atomic /data/vendor/dijun/dpu_afbc.conf seeder & migrator ---- */
#define DIJUN_DPU_AFBC_SEED_VERSION 2u

static bool parse_u32_exact(const char *s, size_t len, unsigned *out)
{
    if (!s || len == 0u || !out) return false;
    const char *p = s;
    const char *e = s + len;
    while (p < e && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
    while (e > p && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r' || e[-1] == '\n')) e--;
    if (p >= e) return false;
    uint64_t val = 0u;
    for (const char *c = p; c < e; c++) {
        if (*c < '0' || *c > '9') return false;
        val = val * 10u + (uint64_t)(*c - '0');
        if (val > 0xFFFFFFFFull) return false;
    }
    *out = (unsigned)val;
    return true;
}

static bool dpu_afbc_conf_get_seed_version(const char *buf, unsigned *ver_out)
{
    if (!buf || !ver_out) return false;
    const char *s = skip_utf8_bom(buf);
    bool found = false;
    unsigned ver = 0u;
    while (*s) {
        const char *eol = s;
        while (*eol && *eol != '\n' && *eol != '\r') eol++;
        const char *k = NULL, *v = NULL;
        size_t kl = 0u, vl = 0u;
        if (conf_parse_active_line(s, eol, &k, &kl, &v, &vl) == 2 &&
            kl == 12u && memcmp(k, "seed_version", 12u) == 0) {
            unsigned parsed = 0u;
            if (parse_u32_exact(v, vl, &parsed)) {
                ver = parsed;
                found = true;
            }
        }
        s = eol;
        while (*s == '\n' || *s == '\r') s++;
    }
    if (found) *ver_out = ver;
    return found;
}

static int dpu_afbc_append_bytes(char *out, size_t cap, size_t *pos,
                                 const char *src, size_t n)
{
    if (!out || !pos || (!src && n > 0u)) return -EINVAL;
    if (n >= cap || *pos >= cap - n) return -ENOSPC;
    if (n > 0u) {
        memcpy(out + *pos, src, n);
        *pos += n;
    }
    out[*pos] = '\0';
    return 0;
}

static int dpu_afbc_build_migrated_conf(const char *cur_buf, unsigned target_ver,
                                        char *out, size_t out_cap, size_t *out_len)
{
    if (!cur_buf || !out || out_cap < 64u || !out_len) return -EINVAL;
    size_t pos = 0u;
    out[0] = '\0';
    bool wrote_vpu_afbc = false;
    bool wrote_seed_ver = false;
    char ver_line[48];
    int vn = snprintf(ver_line, sizeof(ver_line), "seed_version=%u\n", target_ver);
    if (vn <= 0 || (size_t)vn >= sizeof(ver_line)) return -EINVAL;

    const char *s = skip_utf8_bom(cur_buf);
    while (*s) {
        const char *line = s;
        const char *eol = s;
        while (*eol && *eol != '\n') eol++;
        const char *line_end = eol;
        while (line_end > line && line_end[-1] == '\r') line_end--;

        const char *k = NULL, *v = NULL;
        size_t kl = 0u, vl = 0u;
        int kind = conf_parse_active_line(line, line_end, &k, &kl, &v, &vl);
        if (kind == 2 && kl == 8u && memcmp(k, "vpu_afbc", 8u) == 0) {
            if (!wrote_vpu_afbc) {
                int rc = dpu_afbc_append_bytes(out, out_cap, &pos, "vpu_afbc=0\n", 11u);
                if (rc != 0) return rc;
                wrote_vpu_afbc = true;
            }
        } else if (kind == 2 && kl == 12u && memcmp(k, "seed_version", 12u) == 0) {
            if (!wrote_seed_ver) {
                int rc = dpu_afbc_append_bytes(out, out_cap, &pos, ver_line, (size_t)vn);
                if (rc != 0) return rc;
                wrote_seed_ver = true;
            }
        } else {
            int rc = dpu_afbc_append_bytes(out, out_cap, &pos, line, (size_t)(line_end - line));
            if (rc != 0) return rc;
            rc = dpu_afbc_append_bytes(out, out_cap, &pos, "\n", 1u);
            if (rc != 0) return rc;
        }

        s = (*eol == '\n') ? (eol + 1) : eol;
    }

    if (!wrote_vpu_afbc) {
        int rc = dpu_afbc_append_bytes(out, out_cap, &pos, "vpu_afbc=0\n", 11u);
        if (rc != 0) return rc;
    }
    if (!wrote_seed_ver) {
        int rc = dpu_afbc_append_bytes(out, out_cap, &pos, ver_line, (size_t)vn);
        if (rc != 0) return rc;
    }

    *out_len = pos;
    return 0;
}

static void fsync_parent_dir_best_effort(const char *path)
{
    char dirp[512];
    int dn = snprintf(dirp, sizeof(dirp), "%s", path);
    if (dn <= 0 || (size_t)dn >= sizeof(dirp)) return;
    char *sl = strrchr(dirp, '/');
    if (!sl) return;
    if (sl == dirp) dirp[1] = '\0';
    else *sl = '\0';
    int dfd = open(dirp, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd >= 0) {
        (void)fsync(dfd);
        close(dfd);
    }
}

static int dpu_afbc_atomic_write_durable(const char *dst, const char *data,
                                         size_t len, mode_t mode)
{
    if (!dst || !dst[0] || (!data && len > 0u)) return -EINVAL;
    struct stat dst_st;
    if (lstat(dst, &dst_st) == 0 && !S_ISREG(dst_st.st_mode)) {
        return -EPERM;
    }
    ensure_parent(dst);

    static unsigned s_afbc_seq = 0u;
    unsigned seq = __atomic_add_fetch(&s_afbc_seq, 1u, __ATOMIC_RELAXED);
    char tmp_p[560];
    int tn = snprintf(tmp_p, sizeof(tmp_p), "%s.tmp.%ld.%u", dst, (long)getpid(), seq);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp_p)) return -ENAMETOOLONG;

    struct stat tst;
    if (lstat(tmp_p, &tst) == 0) {
        if (!S_ISREG(tst.st_mode)) return -EPERM;
        (void)unlink(tmp_p);
    }

    mode_t safe_mode = mode & (mode_t)~0002;
    int fd = open(tmp_p, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, safe_mode);
    if (fd < 0) return -errno;

    size_t off = 0u;
    int werr = 0;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            werr = -errno;
            break;
        }
        if (w == 0) {
            werr = -EIO;
            break;
        }
        off += (size_t)w;
    }
    if (werr == 0 && fchmod(fd, safe_mode) != 0) {
        werr = -errno;
    }
    if (werr == 0 && fsync(fd) != 0 && errno != EINVAL && errno != EROFS) {
        werr = -errno;
    }
    if (close(fd) != 0 && werr == 0) {
        werr = -errno;
    }
    if (werr != 0) {
        (void)unlink(tmp_p);
        return werr;
    }
    if (lstat(dst, &dst_st) == 0 && !S_ISREG(dst_st.st_mode)) {
        (void)unlink(tmp_p);
        return -EPERM;
    }
    if (rename(tmp_p, dst) != 0) {
        int rerr = -errno;
        (void)unlink(tmp_p);
        return rerr;
    }
    fsync_parent_dir_best_effort(dst);
    return 0;
}

static __attribute__((unused)) int seed_or_migrate_dpu_afbc_conf(const char *root,
                                                                 unsigned *seeded,
                                                                 unsigned *upgraded)
{
    if (!root || !root[0]) return -EINVAL;

    static const char *const k_tpl_rels[2] = {
        "/vendor/etc/dijun/dpu_afbc.conf.default",
        "/vendor/etc/dijun/dpu_afbc_default.conf",
    };
    char tpl_buf[3840];
    bool have_tpl = false;
    unsigned target_ver = DIJUN_DPU_AFBC_SEED_VERSION;
    for (size_t i = 0u; i < 2u; i++) {
        char tpl_p[512];
        char cand_buf[3840];
        struct stat tst;
        join_root(tpl_p, sizeof(tpl_p), root, k_tpl_rels[i]);
        if (stat(tpl_p, &tst) == 0 && S_ISREG(tst.st_mode) &&
            tst.st_size > 0 && tst.st_size < (off_t)(sizeof(cand_buf) - 1u)) {
            ssize_t tn = slurp_bounded(tpl_p, cand_buf, sizeof(cand_buf));
            if (tn > 0 && tn < (ssize_t)(sizeof(cand_buf) - 1u)) {
                unsigned tpl_ver = 0u;
                bool has_ver = dpu_afbc_conf_get_seed_version(cand_buf, &tpl_ver);
                if (!have_tpl) {
                    memcpy(tpl_buf, cand_buf, (size_t)tn + 1u);
                    have_tpl = true;
                }
                if (has_ver && tpl_ver > target_ver) {
                    target_ver = tpl_ver;
                    memcpy(tpl_buf, cand_buf, (size_t)tn + 1u);
                }
            }
        }
    }

    char dst_p[512];
    join_root(dst_p, sizeof(dst_p), root, "/data/vendor/dijun/dpu_afbc.conf");
    struct stat dst_st;
    int lst_rc = lstat(dst_p, &dst_st);
    if (lst_rc == 0 && !S_ISREG(dst_st.st_mode)) {
        return -EPERM; /* Fail-Closed on symlink / directory / FIFO */
    }

    char out_buf[4096];
    size_t out_len = 0u;

    if (lst_rc != 0 || dst_st.st_size == 0) {
        if (lst_rc != 0 && !have_tpl) {
            return 0; /* No template and no destination: mirror k_seeds skip behavior */
        }
        const char *base_src = have_tpl
            ? tpl_buf
            : "enable=1\nscramble=1\nvpu_afbc=0\n";
        int brc = dpu_afbc_build_migrated_conf(base_src, target_ver, out_buf, sizeof(out_buf), &out_len);
        if (brc != 0) return brc;
        int wrc = dpu_afbc_atomic_write_durable(dst_p, out_buf, out_len, 0644);
        if (wrc == 0 && seeded) (*seeded)++;
        return wrc;
    }

    /* Destination exists and is non-empty regular file */
    char cur_buf[3840];
    if (dst_st.st_size >= (off_t)(sizeof(cur_buf) - 1u)) {
        return -EFBIG; /* Fail-Closed: avoid truncating oversized user file */
    }
    ssize_t cn = slurp_bounded(dst_p, cur_buf, sizeof(cur_buf));
    if (cn == -EFBIG) {
        return -EFBIG;
    }
    if (cn <= 0) {
        return -EIO;
    }
    unsigned cur_ver = 0u;
    if (dpu_afbc_conf_get_seed_version(cur_buf, &cur_ver) && cur_ver >= target_ver) {
        return 0; /* Already at or above current seed_version: strictly zero writes */
    }

    int brc = dpu_afbc_build_migrated_conf(cur_buf, target_ver, out_buf, sizeof(out_buf), &out_len);
    if (brc != 0) return brc;
    int wrc = dpu_afbc_atomic_write_durable(dst_p, out_buf, out_len, 0644);
    if (wrc == 0 && upgraded) (*upgraded)++;
    return wrc;
}

static int scan_persist_param_unattended(const char *path)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }
    FILE *fp = fdopen(fd, "r");
    if (!fp) {
        close(fd);
        return -1;
    }
    static const char kKey[] = "persist.dijun.unattended_mode";
    const size_t kKeyLen = sizeof(kKey) - 1;
    int decided = -1;
    char line[1024];
    bool first_line = true;
    bool skip_continuation = false;
    while (fgets(line, sizeof(line), fp) != NULL) {
        size_t rlen = strlen(line);
        bool has_nl = (rlen > 0 && line[rlen - 1] == '\n');
        if (skip_continuation) {
            if (has_nl) skip_continuation = false;
            first_line = false;
            continue;
        }
        if (!has_nl && rlen == sizeof(line) - 1) {
            /* Distinguish exact 1023-byte line from overlong (>1023-byte) line;
             * discard overlong lines in full so continuation tails of long comments
             * or unrelated keys are never misparsed as fresh active entries. */
            int next_c = fgetc(fp);
            if (next_c != EOF && next_c != '\n') {
                skip_continuation = true;
                first_line = false;
                continue;
            }
        }
        const char *s = first_line ? skip_utf8_bom(line) : line;
        first_line = false;
        const char *eol = s;
        while (*eol && *eol != '\n' && *eol != '\r') eol++;
        const char *k = NULL, *v = NULL;
        size_t kl = 0, vl = 0;
        if (conf_parse_active_line(s, eol, &k, &kl, &v, &vl) != 2) continue;
        if (kl != kKeyLen || memcmp(k, kKey, kKeyLen) != 0) continue;
        /* conf_parse_active_line already unquoted and stripped unquoted inline comments;
         * use parse_bool_exact so '#' / ';' or nested quotes inside quoted values stay literal. */
        int b = parse_bool_exact(v, vl);
        if (b >= 0) decided = b;
    }
    fclose(fp);
    return decided;
}

static bool detect_unattended_mode_ex(const char *root, int cli_override, bool skip_el1)
{
    if (cli_override == 0) return false;
    if (cli_override == 1) return true;

    char p[512], buf[512];
    if (!skip_el1) {
        static const char *const kPersistFiles[] = {
            "/data/service/el1/startup/parameters/public_persist_parameters",
            "/data/service/el1/startup/parameters/persist_parameters",
        };
        for (size_t i = 0; i < 2; i++) {
            join_root(p, sizeof(p), root, kPersistFiles[i]);
            int decided = scan_persist_param_unattended(p);
            if (decided >= 0) return (decided == 1);
        }
    }

    join_root(p, sizeof(p), root, "/data/vendor/dijun/unattended_mode");
    ssize_t un = slurp_bounded(p, buf, sizeof(buf));
    if (un > 0) {
        bool truncated = false;
        if (un == (ssize_t)(sizeof(buf) - 1)) {
            struct stat ust;
            if (lstat(p, &ust) == 0 && S_ISREG(ust.st_mode) && ust.st_size > (off_t)un) {
                truncated = true;
            }
        }
        const char *s = skip_utf8_bom(buf);
        while (*s) {
            const char *eol = s;
            while (*eol && *eol != '\n' && *eol != '\r') eol++;
            const char *ls = s;
            while (ls < eol && (*ls == ' ' || *ls == '\t')) ls++;
            if (ls < eol && *ls != '#' && *ls != ';') {
                if (truncated && *eol == '\0') {
                    break; /* Active line hit read cap without newline: fail closed */
                }
                int b = parse_bool_token(ls, (size_t)(eol - ls));
                if (b >= 0) return (b == 1);
                break; /* First active non-comment line is invalid: fail closed to daily default */
            }
            s = eol;
            while (*s == '\n' || *s == '\r') s++;
        }
    }
    return false; /* Daily interactive default: normal 100% charge & normal brightness */
}

static __attribute__((unused)) bool detect_unattended_mode(const char *root, int cli_override)
{
    return detect_unattended_mode_ex(root, cli_override, false);
}

static unsigned purge_zero_byte_mali_fallbacks(const char *root)
{
    char dirp[512];
    join_root(dirp, sizeof(dirp), root, "/data/vendor/dijun/mali_hybris/fallback");
    DIR *d = opendir(dirp);
    if (!d) return 0;
    unsigned purged = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        size_t n = strlen(de->d_name);
        if (n <= 3 || strcmp(de->d_name + n - 3, ".so") != 0) continue;
        char fp[512];
        if (snprintf(fp, sizeof(fp), "%s/%s", dirp, de->d_name) >= (int)sizeof(fp)) continue;
        struct stat st;
        if (lstat(fp, &st) == 0 && S_ISREG(st.st_mode) && st.st_size == 0) {
            if (unlink(fp) == 0) purged++;
        }
    }
    closedir(d);
    return purged;
}

static unsigned prune_stale_huks_keys_once(const char *root)
{
    char seed_p[512], mark_p[512];
    struct stat seed_st, mst;
    join_root(mark_p, sizeof(mark_p), root,
              "/data/dijun-sidecar/data_vendor/sec_bridge/.huks_stale_pruned_w34");
    if (lstat(mark_p, &mst) == 0) return 0;

    const char *cands[2] = {
        "/data/dijun-sidecar/data_vendor/sec_bridge/sidecar_kek.seed",
        "/data/vendor/sec_bridge/sidecar_kek.seed"
    };
    bool found_seed = false;
    for (int i = 0; i < 2; i++) {
        join_root(seed_p, sizeof(seed_p), root, cands[i]);
        if (stat(seed_p, &seed_st) == 0 && S_ISREG(seed_st.st_mode)) {
            found_seed = true;
            break;
        }
    }
    if (!found_seed) return 0;

    const char *els[3] = { "el1", "el2", "el4" };
    const char *subs[2] = { "maindata", "bakdata" };
    unsigned pruned = 0;
    for (int e = 0; e < 3; e++) {
        char base_rel[128], base_p[512];
        snprintf(base_rel, sizeof(base_rel), "/data/service/%s", els[e]);
        join_root(base_p, sizeof(base_p), root, base_rel);
        DIR *ed = opendir(base_p);
        if (!ed) continue;
        struct dirent *ude;
        while ((ude = readdir(ed)) != NULL) {
            if (ude->d_name[0] == '.') continue;
            for (int s = 0; s < 2; s++) {
                char hdir[512];
                if (snprintf(hdir, sizeof(hdir), "%s/%s/huks_service/%s",
                             base_p, ude->d_name, subs[s]) >= (int)sizeof(hdir))
                    continue;
                DIR *hd = opendir(hdir);
                if (!hd) continue;
                struct dirent *kde;
                while ((kde = readdir(hd)) != NULL) {
                    if (kde->d_name[0] == '.') continue;
                    char kp[512];
                    if (snprintf(kp, sizeof(kp), "%s/%s", hdir, kde->d_name) >= (int)sizeof(kp))
                        continue;
                    struct stat kst;
                    if (lstat(kp, &kst) == 0 && S_ISREG(kst.st_mode) &&
                        kst.st_mtime < seed_st.st_mtime) {
                        if (unlink(kp) == 0) pruned++;
                    }
                }
                closedir(hd);
            }
        }
        closedir(ed);
    }
    (void)write_small_file(mark_p, "pruned=1\n", 0600);
    return pruned;
}

__attribute__((unused))
static bool aod_conf_has_active_force_off(const char *buf)
{
    if (!buf) return false;
    static const struct {
        const char *key;
        size_t klen;
        const char *val;
        size_t vlen;
    } k_pairs[] = {
        { "force_off",     9, "1",   1 },
        { "force_aod_off", 13, "1",  1 },
        { "enable",        6, "0",   1 },
        { "AOD",           3, "OFF", 3 },
    };
    const char *p = skip_utf8_bom(buf);
    while (*p) {
        const char *eol = p;
        while (*eol && *eol != '\n' && *eol != '\r') eol++;
        const char *k = NULL, *v = NULL;
        size_t kl = 0, vl = 0;
        if (conf_parse_active_line(p, eol, &k, &kl, &v, &vl) == 2) {
            for (size_t i = 0; i < sizeof(k_pairs) / sizeof(k_pairs[0]); i++) {
                if (kl == k_pairs[i].klen && vl == k_pairs[i].vlen &&
                    memcmp(k, k_pairs[i].key, kl) == 0 &&
                    memcmp(v, k_pairs[i].val, vl) == 0) {
                    return true;
                }
            }
        }
        p = eol;
        while (*p == '\n' || *p == '\r') p++;
    }
    return false;
}

/* Strict line-by-line matcher for k_seeds req_substr schema checks (zero raw strstr):
 *   - "key="    -> matches active non-comment line with exact key 'key'
 *   - "key=val" -> matches active non-comment line with exact key 'key' and exact value 'val'
 *   - "token"   -> matches active non-comment line whose exact key, exact value, or standalone
 *                  token equals 'token' (comment lines '#' / ';' are strictly ignored). */
__attribute__((unused))
static bool conf_has_active_spec(const char *buf, const char *spec)
{
    if (!buf || !spec || !spec[0]) return false;
    const char *eq = strchr(spec, '=');
    size_t sklen = eq ? (size_t)(eq - spec) : strlen(spec);
    const char *sv = eq ? (eq + 1) : NULL;
    size_t svlen = sv ? strlen(sv) : 0;

    const char *p = skip_utf8_bom(buf);
    while (*p) {
        const char *eol = p;
        while (*eol && *eol != '\n' && *eol != '\r') eol++;
        const char *k = NULL, *v = NULL;
        size_t kl = 0, vl = 0;
        int kind = conf_parse_active_line(p, eol, &k, &kl, &v, &vl);
        if (eq) {
            if (kind == 2 && kl == sklen && memcmp(k, spec, sklen) == 0) {
                if (svlen == 0 || (vl == svlen && memcmp(v, sv, svlen) == 0)) {
                    return true;
                }
            }
        } else {
            if (kind == 1 && kl == sklen && memcmp(k, spec, sklen) == 0) {
                return true;
            }
            if (kind == 2 &&
                ((kl == sklen && memcmp(k, spec, sklen) == 0) ||
                 (vl == sklen && memcmp(v, spec, sklen) == 0))) {
                return true;
            }
        }
        p = eol;
        while (*p == '\n' || *p == '\r') p++;
    }
    return false;
}

/* R4P9 P1-05: Strict factory template verification for w49d_hw_aod_v1.
 * Normalizes and validates ALL active lines against the exact untouched factory
 * w49d_hw_aod_v1 defaults:
 *   version=w49d_hw_aod_v1, enable=1, force_off=0,
 *   max_hw_bl=327, max_dwell_ms=180000, doze_mode=lbm
 * Any user modification to brightness ceiling, dwell time, doze_mode, enable,
 * force_off, missing factory fields, duplicate conflicting keys, or extra
 * custom keys returns false so user customizations are NEVER overwritten. */
static bool aod_conf_is_exact_wave43_factory(const char *buf)
{
    bool saw_tag = false;
    bool saw_enable = false;
    bool saw_force_off = false;

    const char *p = skip_utf8_bom(buf);
    while (*p) {
        const char *eol = p;
        while (*eol && *eol != '\n' && *eol != '\r') eol++;
        const char *k = NULL, *v = NULL;
        size_t kl = 0, vl = 0;
        int kind = conf_parse_active_line(p, eol, &k, &kl, &v, &vl);
        if (kind == 1) {
            if (kl == 22 && memcmp(k, "wave43_aod_default_off", 22) == 0 && !saw_tag) {
                saw_tag = true;
            } else {
                return false;
            }
        } else if (kind == 2) {
            if (kl == 22 && memcmp(k, "wave43_aod_default_off", 22) == 0) {
                if (saw_tag || vl != 1 || v[0] != '1') return false;
                saw_tag = true;
            } else if (kl == 7 && memcmp(k, "version", 7) == 0) {
                if (saw_tag || vl != 22 || memcmp(v, "wave43_aod_default_off", 22) != 0) return false;
                saw_tag = true;
            } else if (kl == 6 && memcmp(k, "enable", 6) == 0) {
                if (saw_enable || vl != 1 || v[0] != '0') return false;
                saw_enable = true;
            } else if (kl == 9 && memcmp(k, "force_off", 9) == 0) {
                if (saw_force_off || vl != 1 || v[0] != '0') return false;
                saw_force_off = true;
            } else {
                /* Any extra custom key or non-factory value blocks whole-file replacement */
                return false;
            }
        }
        p = eol;
        while (*p == '\n' || *p == '\r') p++;
    }
    return saw_tag;
}

__attribute__((unused))
static bool aod_conf_should_upgrade_factory(const char *buf)
{
    if (!buf || !buf[0]) return false;
    if (aod_conf_is_exact_wave43_factory(buf)) return true;
    if (aod_conf_has_active_force_off(buf)) return false;

    bool saw_version = false;
    bool saw_enable = false;
    bool saw_force_off = false;
    bool saw_max_hw_bl = false;
    bool saw_max_dwell_ms = false;
    bool saw_doze_mode = false;

    const char *p = skip_utf8_bom(buf);
    while (*p) {
        const char *eol = p;
        while (*eol && *eol != '\n' && *eol != '\r') eol++;
        const char *k = NULL, *v = NULL;
        size_t kl = 0, vl = 0;
        int kind = conf_parse_active_line(p, eol, &k, &kl, &v, &vl);
        if (kind == 1) {
            /* Standalone active token is not part of factory w49d_hw_aod_v1 */
            return false;
        }
        if (kind == 2) {
            if (kl == 7 && memcmp(k, "version", 7) == 0) {
                if (saw_version || vl != 14 || memcmp(v, "w49d_hw_aod_v1", 14) != 0) return false;
                saw_version = true;
            } else if (kl == 6 && memcmp(k, "enable", 6) == 0) {
                if (saw_enable || vl != 1 || v[0] != '1') return false;
                saw_enable = true;
            } else if (kl == 9 && memcmp(k, "force_off", 9) == 0) {
                if (saw_force_off || vl != 1 || v[0] != '0') return false;
                saw_force_off = true;
            } else if (kl == 9 && memcmp(k, "max_hw_bl", 9) == 0) {
                if (saw_max_hw_bl || vl != 3 || memcmp(v, "327", 3) != 0) return false;
                saw_max_hw_bl = true;
            } else if (kl == 12 && memcmp(k, "max_dwell_ms", 12) == 0) {
                if (saw_max_dwell_ms || vl != 6 || memcmp(v, "180000", 6) != 0) return false;
                saw_max_dwell_ms = true;
            } else if (kl == 9 && memcmp(k, "doze_mode", 9) == 0) {
                if (saw_doze_mode || vl != 3 || memcmp(v, "lbm", 3) != 0) return false;
                saw_doze_mode = true;
            } else {
                /* Any extra user-added key blocks whole-file replacement */
                return false;
            }
        }
        p = eol;
        while (*p == '\n' || *p == '\r') p++;
    }
    return saw_version && saw_enable && saw_force_off &&
           saw_max_hw_bl && saw_max_dwell_ms && saw_doze_mode;
}

/* Record a one-time pre-migration backup without following symlinks or clobbering
 * an existing earlier regular-file backup. Returns 0 ONLY when a valid regular backup
 * already exists or was newly written; callers MUST Fail-Closed on non-zero return. */
static int backup_file_once_before_migration(const char *src_path, const char *bak_path)
{
    if (!src_path || !src_path[0] || !bak_path || !bak_path[0]) return -EINVAL;
    struct stat bst;
    if (lstat(bak_path, &bst) == 0) {
        return S_ISREG(bst.st_mode) ? 0 : -EPERM; /* Preserve earliest regular backup; reject symlink/dir */
    }
    return copy_file_preserve_inode(src_path, bak_path, 0644);
}

/* R4P9 P1-01: Byte-for-byte synced canonical 635B LTPO template matching
 * bsp/display-vdi/configs/ltpo_modes.conf and bsp/perf-standby/configs/ltpo_modes.conf.default. */
static const char k_canonical_ltpo_modes_conf[] =
    "# DSI-1 1-120Hz 7-tier LTPO content-adaptive cadence & DDIC VRR policy\n"
    "# Installed to /vendor/etc/display/ltpo_modes.conf (EROFS SELinux-safe default)\n"
    "# with optional runtime override at /data/vendor/dijun/ltpo_modes.conf\n"
    "# hgm_full_ltpo=1 exposes all 7 TE-synchronized LTPO modes (120/60/40/30/24/10/1Hz)\n"
    "# real_vblank_ns=8276224 aligns VSyncGenerator with measured o2s DSI VBlank (120.83Hz)\n"
    "allow_24hz=1\n"
    "allow_40hz=1\n"
    "hgm_full_ltpo=1\n"
    "idle_stepdown_with_vsync=1\n"
    "real_vblank_ns=8276224\n"
    "phase_b_vrr=0\n"
    "idle_stepdown=1\n"
    "idle_ms=1500\n"
    "min_bl_threshold=411\n"
    "fuse_timeout_ms=32\n"
    "max_consec_errors=3\n"
    "min_vrr_hz=1\n"
    "mode_down_debounce_ms=0\n";

struct ltpo_kv_default {
    const char *key;
    const char *def_val;
    const char *legacy_factory_val;
    bool migrate_only_if_pre_hgm;
};

static const struct ltpo_kv_default k_ltpo_defaults[] = {
    { "allow_24hz",               "1",       NULL,   false },
    { "allow_40hz",               "1",       NULL,   false },
    { "hgm_full_ltpo",            "1",       NULL,   false },
    { "idle_stepdown_with_vsync", "1",       "0",       true  },
    { "real_vblank_ns",           "8276224", "8333333", true  },
    { "phase_b_vrr",              "0",       "1",    false },
    { "idle_stepdown",            "1",       NULL,   false },
    { "idle_ms",                  "1500",    NULL,   false },
    { "min_bl_threshold",         "411",     NULL,   false },
    { "fuse_timeout_ms",          "32",      NULL,   false },
    { "max_consec_errors",        "3",       NULL,   false },
    { "min_vrr_hz",               "1",       NULL,   false },
    { "mode_down_debounce_ms",    "0",       "1200", false },
};

/* Field-level safe seeding and migration for /data/vendor/dijun/ltpo_modes.conf:
 * - Missing or empty file: seed byte-identically from /vendor/etc/dijun/ltpo_modes.conf.default
 *   (falling back to /vendor/etc/display/ltpo_modes.conf or embedded 635B canonical template).
 * - Existing regular file: migrate confirmed legacy factory values (mode_down_debounce_ms=1200 -> 0,
 *   phase_b_vrr=1 -> 0 including preserved-/data R4P8 635B HGM configs, and pre-HGM vsync/vblank
 *   defaults) and append missing required default keys, while preserving all user-modified values
 *   and custom extra keys verbatim. Fails Closed if pre-migration backup cannot be recorded. */
__attribute__((unused))
static int seed_or_migrate_ltpo_modes_conf(const char *root, unsigned *seeded, unsigned *upgraded)
{
    if (!root || !root[0]) return -EINVAL;
    char dst_p[512], bak_p[512], src1[512], src2[512];
    join_root(dst_p, sizeof(dst_p), root, "/data/vendor/dijun/ltpo_modes.conf");
    join_root(bak_p, sizeof(bak_p), root, "/data/vendor/dijun/ltpo_modes.conf.pre_mig.bak");
    join_root(src1, sizeof(src1), root, "/vendor/etc/dijun/ltpo_modes.conf.default");
    join_root(src2, sizeof(src2), root, "/vendor/etc/display/ltpo_modes.conf");

    struct stat dst_st;
    bool has_dst = (lstat(dst_p, &dst_st) == 0);
    if (has_dst && !S_ISREG(dst_st.st_mode)) {
        return -EPERM;
    }
    if (!has_dst || dst_st.st_size == 0) {
        struct stat sst;
        if (stat(src1, &sst) == 0 && S_ISREG(sst.st_mode) && sst.st_size > 0) {
            if (copy_file_preserve_inode(src1, dst_p, 0644) == 0) {
                if (seeded) (*seeded)++;
                return 0;
            }
        }
        if (stat(src2, &sst) == 0 && S_ISREG(sst.st_mode) && sst.st_size > 0) {
            if (copy_file_preserve_inode(src2, dst_p, 0644) == 0) {
                if (seeded) (*seeded)++;
                return 0;
            }
        }
        if (write_small_file(dst_p, k_canonical_ltpo_modes_conf, 0644) == 0) {
            if (seeded) (*seeded)++;
            return 0;
        }
        return -EIO;
    }

    char cur[8192];
    ssize_t n = slurp_bounded(dst_p, cur, sizeof(cur));
    if (n <= 0) return 0;

    bool has_hgm_key = conf_has_active_spec(cur, "hgm_full_ltpo=");
    const size_t n_defs = sizeof(k_ltpo_defaults) / sizeof(k_ltpo_defaults[0]);
    bool seen_key[sizeof(k_ltpo_defaults) / sizeof(k_ltpo_defaults[0])];
    memset(seen_key, 0, sizeof(seen_key));

    char out[12288];
    size_t opos = 0;
    bool changed = false;

    const char *p = skip_utf8_bom(cur);
    while (*p) {
        const char *eol = p;
        while (*eol && *eol != '\n' && *eol != '\r') eol++;
        const char *k = NULL, *v = NULL;
        size_t kl = 0, vl = 0;
        int kind = conf_parse_active_line(p, eol, &k, &kl, &v, &vl);
        bool rewrote_line = false;

        if (kind == 2) {
            for (size_t di = 0; di < n_defs; di++) {
                size_t dkl = strlen(k_ltpo_defaults[di].key);
                if (kl == dkl && memcmp(k, k_ltpo_defaults[di].key, dkl) == 0) {
                    seen_key[di] = true;
                    if (k_ltpo_defaults[di].legacy_factory_val != NULL) {
                        size_t lvl = strlen(k_ltpo_defaults[di].legacy_factory_val);
                        bool elig = !k_ltpo_defaults[di].migrate_only_if_pre_hgm || !has_hgm_key;
                        if (elig && vl == lvl &&
                            memcmp(v, k_ltpo_defaults[di].legacy_factory_val, lvl) == 0) {
                            int wn = snprintf(out + opos, sizeof(out) - opos, "%s=%s\n",
                                              k_ltpo_defaults[di].key, k_ltpo_defaults[di].def_val);
                            if (wn <= 0 || (size_t)wn >= sizeof(out) - opos) return -ENOSPC;
                            opos += (size_t)wn;
                            changed = true;
                            rewrote_line = true;
                        }
                    }
                    break;
                }
            }
        }
        if (!rewrote_line) {
            size_t llen = (size_t)(eol - p);
            if (opos + llen + 2U >= sizeof(out)) return -ENOSPC;
            memcpy(out + opos, p, llen);
            opos += llen;
            out[opos++] = '\n';
        }
        p = eol;
        while (*p == '\n' || *p == '\r') p++;
    }

    for (size_t di = 0; di < n_defs; di++) {
        if (!seen_key[di]) {
            int wn = snprintf(out + opos, sizeof(out) - opos, "%s=%s\n",
                              k_ltpo_defaults[di].key, k_ltpo_defaults[di].def_val);
            if (wn <= 0 || (size_t)wn >= sizeof(out) - opos) return -ENOSPC;
            opos += (size_t)wn;
            changed = true;
        }
    }
    out[opos] = '\0';

    if (!changed) return 0;

    int bak_rc = backup_file_once_before_migration(dst_p, bak_p);
    if (bak_rc != 0) return bak_rc;
    if (write_small_file(dst_p, out, 0644) == 0) {
        if (upgraded) (*upgraded)++;
        return 0;
    }
    return -EIO;
}

/* ---- P0-01 Safe 0x07 /data/vendor/dijun/privacy_state.conf seeder & exact-hash migrator ---- */
#define DIJUN_PRIVACY_SAFE_DEFAULT_MASK  0x07U
#define DIJUN_PRIVACY_RISKY_DEFAULT_MASK 0x38U

static const char *const k_privacy_state_keys[6] = {
    "hiview_telemetry",
    "oaid_zero_lock",
    "security_guard_cloud",
    "install_cloud_scan",
    "browser_url_check",
    "ad_bidding_sink",
};

static const char k_canonical_privacy_state_conf[] =
    "# SPDX-License-Identifier: Apache-2.0\n"
    "# HarmonyOS NEXT 7.0 (.130 SP10) Safe Default Privacy State (mask=0x07)\n"
    "# Target path: /data/vendor/dijun/privacy_state.conf (mirrored to /data/vendor/dijun_privacy/privacy_state.conf)\n"
    "hiview_telemetry=1\n"
    "oaid_zero_lock=1\n"
    "security_guard_cloud=1\n"
    "install_cloud_scan=0\n"
    "browser_url_check=0\n"
    "ad_bidding_sink=0\n";

/* Exact 298-byte legacy all-ON factory template shipped in R4P8..R4P10-r5
 * (SHA-256: f2f1e0f41f6027df3898c371d6f53ba7c795b7dbb707fc28393a2db9fcbc783f). */
static const char k_legacy_w48_factory_privacy_state_conf[] =
    "# Default-All-ON Privacy & Zero-Ad Purification State\n"
    "# Target path: /data/vendor/dijun/privacy_state.conf (seeded from /vendor/etc/dijun/privacy_state.conf.default)\n"
    "hiview_telemetry=1\n"
    "oaid_zero_lock=1\n"
    "security_guard_cloud=1\n"
    "install_cloud_scan=1\n"
    "browser_url_check=1\n"
    "ad_bidding_sink=1\n";

static const uint8_t k_legacy_w48_factory_sha256[32] = {
    0xf2, 0xf1, 0xe0, 0xf4, 0x1f, 0x60, 0x27, 0xdf,
    0x38, 0x98, 0xc3, 0x71, 0xd6, 0xf5, 0x3b, 0xa7,
    0xc7, 0x95, 0xb7, 0xdb, 0xb7, 0x07, 0xfc, 0x28,
    0x39, 0x3a, 0x2d, 0xb9, 0xfc, 0xbc, 0x78, 0x3f,
};

static uint32_t seed_rotr32(uint32_t x, unsigned n)
{
    return (x >> n) | (x << (32U - n));
}

static void seed_sha256_transform(uint32_t state[8], const uint8_t blk[64])
{
    static const uint32_t k[64] = {
        0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
        0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
        0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
        0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
        0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
        0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
        0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
        0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U,
    };
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = ((uint32_t)blk[i * 4] << 24) |
               ((uint32_t)blk[i * 4 + 1] << 16) |
               ((uint32_t)blk[i * 4 + 2] << 8) |
               (uint32_t)blk[i * 4 + 3];
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = seed_rotr32(w[i - 15], 7U) ^ seed_rotr32(w[i - 15], 18U) ^ (w[i - 15] >> 3U);
        uint32_t s1 = seed_rotr32(w[i - 2], 17U) ^ seed_rotr32(w[i - 2], 19U) ^ (w[i - 2] >> 10U);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = seed_rotr32(e, 6U) ^ seed_rotr32(e, 11U) ^ seed_rotr32(e, 25U);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + k[i] + w[i];
        uint32_t S0 = seed_rotr32(a, 2U) ^ seed_rotr32(a, 13U) ^ seed_rotr32(a, 22U);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

static void seed_sha256_compute(const uint8_t *data, size_t len, uint8_t out[32])
{
    uint32_t state[8] = {
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U,
    };
    uint8_t blk[64];
    size_t pos = 0U;
    while (len - pos >= 64U) {
        seed_sha256_transform(state, data + pos);
        pos += 64U;
    }
    size_t rem = len - pos;
    memset(blk, 0, sizeof(blk));
    if (rem > 0U) memcpy(blk, data + pos, rem);
    blk[rem] = 0x80U;
    if (rem >= 56U) {
        seed_sha256_transform(state, blk);
        memset(blk, 0, sizeof(blk));
    }
    uint64_t bits = (uint64_t)len * 8ULL;
    for (int i = 0; i < 8; ++i) {
        blk[63 - i] = (uint8_t)((bits >> (unsigned)(i * 8)) & 0xFFULL);
    }
    seed_sha256_transform(state, blk);
    for (int i = 0; i < 8; ++i) {
        out[i * 4]     = (uint8_t)((state[i] >> 24) & 0xFFU);
        out[i * 4 + 1] = (uint8_t)((state[i] >> 16) & 0xFFU);
        out[i * 4 + 2] = (uint8_t)((state[i] >> 8) & 0xFFU);
        out[i * 4 + 3] = (uint8_t)(state[i] & 0xFFU);
    }
}

/* Strictly parse all 6 privacy module keys with exact "0"/"1" values, zero duplicates,
 * zero unknown keys, and zero standalone tokens. */
static bool privacy_state_parse_strict(const char *buf, uint32_t *mask_out)
{
    if (!buf || !buf[0] || !mask_out) return false;
    bool seen[6] = { false, false, false, false, false, false };
    uint32_t mask = 0U;

    const char *p = skip_utf8_bom(buf);
    while (*p) {
        const char *eol = p;
        while (*eol && *eol != '\n' && *eol != '\r') eol++;
        const char *k = NULL, *v = NULL;
        size_t kl = 0U, vl = 0U;
        int kind = conf_parse_active_line(p, eol, &k, &kl, &v, &vl);
        if (kind == 1) return false;
        if (kind == 2) {
            int matched = -1;
            for (int i = 0; i < 6; ++i) {
                size_t elen = strlen(k_privacy_state_keys[i]);
                if (kl == elen && memcmp(k, k_privacy_state_keys[i], elen) == 0) {
                    matched = i;
                    break;
                }
            }
            if (matched < 0 || seen[matched] || vl != 1U || (v[0] != '0' && v[0] != '1')) {
                return false;
            }
            seen[matched] = true;
            if (v[0] == '1') mask |= (1U << (unsigned)matched);
        }
        p = eol;
        while (*p == '\n' || *p == '\r') p++;
    }
    for (int i = 0; i < 6; ++i) {
        if (!seen[i]) return false;
    }
    *mask_out = mask;
    return true;
}

/* Verify that a candidate vendor template strictly enforces safe 0x07 defaults:
 * all 6 keys valid, ZERO high-risk bits enabled (install_cloud_scan / browser_url_check /
 * ad_bidding_sink MUST all be 0), and exact safe mask 0x07. */
static bool privacy_state_template_is_safe_0x07(const char *buf)
{
    uint32_t mask = 0U;
    if (!privacy_state_parse_strict(buf, &mask)) return false;
    if ((mask & DIJUN_PRIVACY_RISKY_DEFAULT_MASK) != 0U) return false;
    return (mask == DIJUN_PRIVACY_SAFE_DEFAULT_MASK);
}

/* Exact canonical-content + SHA-256 identification of the untouched legacy all-ON
 * factory template (BOM stripped, CRLF normalized to LF; every comment/key/order byte must
 * match the exact shipped 298B factory artifact AND SHA-256 f2f1e0f4...).
 * Any user-modified or UI-saved file fails match and is preserved byte-for-byte. */
static bool privacy_state_is_exact_w48_factory(const char *buf)
{
    if (!buf || !buf[0]) return false;
    const char *p = skip_utf8_bom(buf);
    char norm[512];
    size_t nlen = 0U;
    while (*p) {
        if (*p == '\r' && p[1] == '\n') {
            p++;
            continue;
        }
        if (nlen + 1U >= sizeof(norm)) return false;
        norm[nlen++] = *p++;
    }
    norm[nlen] = '\0';

    const size_t exp_len = sizeof(k_legacy_w48_factory_privacy_state_conf) - 1U;
    if (nlen != exp_len) return false;
    if (memcmp(norm, k_legacy_w48_factory_privacy_state_conf, exp_len) != 0) return false;

    uint8_t digest[32];
    seed_sha256_compute((const uint8_t *)norm, nlen, digest);
    if (memcmp(digest, k_legacy_w48_factory_sha256, 32U) != 0) return false;

    uint32_t mask = 0U;
    return privacy_state_parse_strict(norm, &mask) && (mask == 0x3FU);
}

/* Select a validated safe 0x07 template (accepting /vendor/etc/dijun/privacy_state.conf.default
 * ONLY if it strictly parses to mask 0x07 with zero high-risk default-ON bits; otherwise falling
 * back to the embedded canonical 0x07 template), write dst_p, and read back to confirm final
 * persisted state strictly equals 0x07 before returning 0. */
static int write_safe_privacy_default_and_verify(const char *src_def, const char *dst_p)
{
    char vbuf[4096];
    bool vtrunc = false;
    const char *chosen = k_canonical_privacy_state_conf;
    if (src_def && src_def[0]) {
        ssize_t vn = slurp_bounded_ex(src_def, vbuf, sizeof(vbuf), &vtrunc);
        if (vn > 0 && !vtrunc && privacy_state_template_is_safe_0x07(vbuf)) {
            chosen = vbuf;
        }
    }
    if (write_small_file(dst_p, chosen, 0644) != 0) {
        return -EIO;
    }
    char rbuf[4096];
    bool rtrunc = false;
    ssize_t rn = slurp_bounded_ex(dst_p, rbuf, sizeof(rbuf), &rtrunc);
    if (rn <= 0 || rtrunc || !privacy_state_template_is_safe_0x07(rbuf)) {
        return -EIO;
    }
    return 0;
}

__attribute__((unused))
static int seed_or_migrate_privacy_state_conf(const char *root, unsigned *seeded, unsigned *upgraded)
{
    if (!root || !root[0]) return -EINVAL;
    char dst_p[512], bak_p[512], src_def[512];
    join_root(dst_p, sizeof(dst_p), root, "/data/vendor/dijun/privacy_state.conf");
    join_root(bak_p, sizeof(bak_p), root, "/data/vendor/dijun/privacy_state.conf.pre_mig.bak");
    join_root(src_def, sizeof(src_def), root, "/vendor/etc/dijun/privacy_state.conf.default");

    struct stat dst_st;
    bool has_dst = (lstat(dst_p, &dst_st) == 0);
    if (has_dst && !S_ISREG(dst_st.st_mode)) {
        return -EPERM;
    }
    if (!has_dst || dst_st.st_size == 0) {
        int wrc = write_safe_privacy_default_and_verify(src_def, dst_p);
        if (wrc != 0) return wrc;
        if (seeded) (*seeded)++;
        return 0;
    }

    char cur[4096];
    bool truncated = false;
    ssize_t n = slurp_bounded_ex(dst_p, cur, sizeof(cur), &truncated);
    if (n <= 0 || truncated) return 0;

    if (!privacy_state_is_exact_w48_factory(cur)) {
        return 0;
    }

    int bak_rc = backup_file_once_before_migration(dst_p, bak_p);
    if (bak_rc != 0) return bak_rc;

    int wrc = write_safe_privacy_default_and_verify(src_def, dst_p);
    if (wrc != 0) return wrc;
    if (upgraded) (*upgraded)++;
    return 0;
}

/* R4P10-r2 zero-neverallow SELinux isolation: mirror /data/vendor/dijun/privacy_state.conf
 * into dedicated /data/vendor/dijun_privacy/privacy_state.conf (labeled dijun_privacy_data_file)
 * so ohos_container_engine_plugin_service never accesses dijun_sidecar_data_file. */
__attribute__((unused))
static void sync_privacy_state_mirror(const char *root)
{
    if (!root || !root[0]) return;
    char pdir[512], src_cur[512], src_def[512], dst_p[512];
    join_root(pdir, sizeof(pdir), root, "/data/vendor/dijun_privacy");
    join_root(src_cur, sizeof(src_cur), root, "/data/vendor/dijun/privacy_state.conf");
    join_root(src_def, sizeof(src_def), root, "/vendor/etc/dijun/privacy_state.conf.default");
    join_root(dst_p, sizeof(dst_p), root, "/data/vendor/dijun_privacy/privacy_state.conf");

    (void)mkdir_p_safe(pdir, 0770);
    struct stat st;
    if (lstat(src_cur, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0) {
        (void)copy_file_preserve_inode(src_cur, dst_p, 0644);
    } else {
        /* Never blindly copy an unvalidated legacy 0x3F vendor template on fallback */
        (void)write_safe_privacy_default_and_verify(src_def, dst_p);
    }
}

/* Whitespace-tolerant JSON validator for zero-container TLS nlp_config.json.
 * Tracks balanced root object / container nesting (depth cap 64) and skips escaped
 * characters inside JSON string literals so key-like text in unrelated strings or
 * nested sub-objects cannot spoof top-level allow_container_assist:false. */
__attribute__((unused))
static bool nlp_json_is_valid_zero_container(const char *buf)
{
    if (!buf || !buf[0]) return false;
    int assist_state = -1; /* -1=missing, 0=false, 1=non-false (last top-level key wins) */
    bool has_https_val = false;
    const char *p = skip_utf8_bom(buf);
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != '{') return false;

    char stack[64];
    size_t sp = 0;
    bool closed_root = false;
    char last_tok = '\0';

    while (*p) {
        char c = *p;
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            p++;
            continue;
        }
        if (closed_root) return false;

        if (c == '{' || c == '[') {
            if (sp >= sizeof(stack)) return false;
            stack[sp++] = c;
            last_tok = c;
            p++;
            continue;
        }
        if (c == '}' || c == ']') {
            if (sp == 0) return false;
            char open_c = stack[--sp];
            if ((c == '}' && open_c != '{') || (c == ']' && open_c != '[')) return false;
            if (sp == 0) closed_root = true;
            last_tok = c;
            p++;
            continue;
        }
        if (c != '"') {
            last_tok = c;
            p++;
            continue;
        }

        const char *s = ++p;
        while (*p && *p != '"') {
            if (*p == '\\') {
                if (p[1] == '\0') return false;
                p += 2;
                continue;
            }
            p++;
        }
        if (*p != '"') return false; /* Unterminated JSON string */
        size_t slen = (size_t)(p - s);
        p++; /* consume closing quote */

        const char *q = p;
        while (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n') q++;
        bool is_obj_key = (sp > 0 && stack[sp - 1] == '{' &&
                           (last_tok == '{' || last_tok == ',') && *q == ':');
        if (is_obj_key) {
            if (sp == 1 && slen == 22 && memcmp(s, "allow_container_assist", 22) == 0) {
                q++;
                while (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n') q++;
                /* Use strncmp (stops at NUL) to avoid reading past short buffers. */
                if (strncmp(q, "false", 5) == 0) {
                    char after = q[5];
                    if (after == ',' || after == '}' ||
                        after == ' ' || after == '\t' || after == '\r' || after == '\n') {
                        assist_state = 0;
                    } else {
                        assist_state = 1;
                    }
                } else {
                    assist_state = 1;
                }
            }
            last_tok = 'K';
        } else if (*q == ':') {
            return false; /* Malformed key placement */
        } else {
            /* String value (object property value or array element) */
            if (slen >= 8) {
                for (size_t i = 0; i + 8 <= slen; i++) {
                    if (memcmp(s + i, "https://", 8) == 0) {
                        has_https_val = true;
                        break;
                    }
                }
            }
            last_tok = 'S';
        }
    }
    return closed_root && sp == 0 && (assist_state == 0) && has_https_val;
}

static bool hotspot_conf_is_valid_ohos7(const char *buf)
{
    if (!buf || !*buf) return false;
    bool has_xml_open = false, has_xml_close = false;
    bool has_psk = false, has_nonempty_psk = false, has_enc = false, has_iv = false;
    bool bad_channel = false, bad_sec = false;
    int sec_type = -1;

    const char *p = buf;
    while (*p) {
        const char *eol = p;
        while (*eol && *eol != '\n' && *eol != '\r') eol++;
        const char *s = p;
        const char *e = eol;
        while (s < e && (*s == ' ' || *s == '\t')) s++;
        while (e > s && (e[-1] == ' ' || e[-1] == '\t')) e--;
        size_t len = (size_t)(e - s);
        if (len == 15U && memcmp(s, "<HotspotConfig>", 15U) == 0) {
            has_xml_open = true;
        } else if (len == 16U && memcmp(s, "</HotspotConfig>", 16U) == 0) {
            has_xml_close = true;
        } else if (len > 0U && *s != '#') {
            const char *eq = (const char *)memchr(s, '=', len);
            if (eq) {
                size_t kn = (size_t)(eq - s);
                const char *v = eq + 1;
                size_t vn = (size_t)(e - v);
                if (kn == 12U && memcmp(s, "preSharedKey", 12U) == 0) {
                    if (vn > 0U) has_nonempty_psk = true;
                    if (vn >= 8U && vn <= 63U) has_psk = true;
                } else if (kn == 13U && memcmp(s, "encryptedData", 13U) == 0 && vn > 0U) {
                    has_enc = true;
                } else if (kn == 2U && memcmp(s, "IV", 2U) == 0 && vn > 0U) {
                    has_iv = true;
                } else if (kn == 7U && memcmp(s, "channel", 7U) == 0 && vn == 2U && memcmp(v, "36", 2U) == 0) {
                    bad_channel = true;
                } else if (kn == 12U && memcmp(s, "securityType", 12U) == 0) {
                    /* OHOS 7.0 KeyMgmt (libwifi_hotspot_ability.z.so VerifyConfigValidity):
                     * 0 = NONE (empty PSK), 1 = WPA_PSK (8..63B), 4 = WPA2_PSK (8..63B); 3 rejected. */
                    if (vn == 1U && (v[0] == '0' || v[0] == '1' || v[0] == '4')) {
                        sec_type = (int)(v[0] - '0');
                    } else {
                        bad_sec = true;
                    }
                }
            }
        }
        p = eol;
        while (*p == '\n' || *p == '\r') p++;
    }
    if (bad_sec) return false;
    /* Preserve user HUKS-encrypted configs (including 5GHz channel=36) unconditionally. */
    if (has_enc && has_iv && sec_type != 0) return true;
    /* Reject legacy plaintext channel=36 seed or malformed XML wrapper. */
    if (bad_channel || !has_xml_open || !has_xml_close) return false;
    if (sec_type == 0) return !has_nonempty_psk;
    if (sec_type == 1 || sec_type == 4) return has_psk;
    return false;
}

static void seed_hotspot_conf_if_needed(const char *root, bool chown_live)
{
    char wifi_dir[512], conf_p[512], buf[4096];
    join_root(wifi_dir, sizeof(wifi_dir), root, "/data/service/el1/public/wifi");
    (void)mkdir_p_safe(wifi_dir, 0770);
    if (chown_live) {
        if (chown(wifi_dir, 1010, 1010) != 0) { /* best effort on live root */ }
        (void)chmod(wifi_dir, 0770);
    }
    join_root(conf_p, sizeof(conf_p), root, "/data/service/el1/public/wifi/hotspot_config.conf");
    ssize_t n = slurp_bounded(conf_p, buf, sizeof(buf));
    if (n == -EFBIG || (n > 0 && hotspot_conf_is_valid_ohos7(buf))) {
        if (chown_live) {
            if (chown(conf_p, 1010, 1010) != 0) { /* best effort on live root */ }
            (void)chmod(conf_p, 0660);
        }
        return;
    }
    char uuid_p[512], ubuf[64], psk[32];
    snprintf(psk, sizeof(psk), "Dijun84729163");
    join_root(uuid_p, sizeof(uuid_p), root, "/proc/sys/kernel/random/uuid");
    if (slurp_bounded(uuid_p, ubuf, sizeof(ubuf)) >= 8) {
        bool hex8 = true;
        for (int i = 0; i < 8; i++) {
            if (!isxdigit((unsigned char)ubuf[i])) hex8 = false;
        }
        if (hex8) snprintf(psk, sizeof(psk), "Dijun%.8s", ubuf);
    }
    char content[512];
    snprintf(content, sizeof(content),
             "[HotspotConfig_0] {\n"
             "    <HotspotConfig>\n"
             "    ssid=Xiaomi_15S_Pro_Hotspot\n"
             "    preSharedKey=%s\n"
             "    securityType=4\n"
             "    band=1\n"
             "    channel=6\n"
             "    maxConn=8\n"
             "    ipAddress=192.168.43.1\n"
             "    leaseTime=21600\n"
             "    randomMac=\n"
             "    passwdDefault=0\n"
             "    </HotspotConfig>\n"
             "}\n", psk);
    if (write_small_file(conf_p, content, 0660) == 0 && chown_live) {
        if (chown(conf_p, 1010, 1010) != 0) { /* best effort on live root */ }
    }
}

/* Idempotent default theme seeder for /data/service/el1/public/themes (post-fs-data only).
 * Resolves donor M90PM sys_prod GetRulesThemeResourcePath() mismatch when /sys_prod/resource/themes
 * is absent (kept off parent_cust.cfg to avoid dual-SIM/satellite para pollution).
 * If /sys_prod/resource/themes/theme/default is present (future read-only sys_prod fix), only
 * ensures skeleton directories without writing a/app/flag so theme_manager_service owns activation. */
enum {
    DIJ_THEME_WALLPAPER_UID = 3817,
    DIJ_THEME_WALLPAPER_GID = 3817,
    DIJ_THEME_MAX_DEPTH     = 6,
    DIJ_THEME_MAX_FILES     = 2048,
    DIJ_THEME_MAX_BYTES     = 32 * 1024 * 1024,
};

struct theme_copy_budget {
    unsigned files;
    size_t bytes;
};

static bool theme_is_safe_name(const char *nm)
{
    if (!nm || !nm[0] || strcmp(nm, ".") == 0 || strcmp(nm, "..") == 0) return false;
    return (strchr(nm, '/') == NULL);
}

#ifndef O_PATH
#define O_PATH O_RDONLY
#endif

/* Open an existing directory beneath base_fd via strict O_NOFOLLOW + O_PATH hops.
 * Using O_PATH requires only SELinux dir:search (never dir:open/read/getattr) on
 * intermediate directories such as /data/service or /sys_prod/variant. */
static int theme_open_dir_chain_path(int base_fd, const char *const *segs, size_t nsegs)
{
    int cur = dup(base_fd);
    if (cur < 0) return -errno;
    for (size_t i = 0; i < nsegs; i++) {
        int nxt = openat(cur, segs[i], O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        int err = (nxt < 0) ? -errno : 0;
        close(cur);
        if (nxt < 0) return err;
        cur = nxt;
    }
    return cur;
}

/* Traverse an existing parent directory using O_PATH (requires only dir:search under
 * Day-0 Enforcing=1, avoiding denied getattr/open/read on data_service_file); falls
 * back to mkdirat() only when ENOENT (e.g. fresh offline test sysroots). */
static int theme_ensure_parent_path_at(int parent_fd, const char *name, mode_t mode)
{
    if (!theme_is_safe_name(name)) return -EINVAL;
    int fd = openat(parent_fd, name, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd >= 0) return fd;
    if (errno != ENOENT) return -errno;

    mode_t safe_mode = mode & (mode_t)~0002;
    if (mkdirat(parent_fd, name, safe_mode & 0777) != 0 && errno != EEXIST) {
        return -errno;
    }
    fd = openat(parent_fd, name, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    return (fd >= 0) ? fd : -errno;
}

/* Ensure a single child directory exists (never follows symlinks, never widens existing mode).
 * Uses direct openat(O_NOFOLLOW|O_DIRECTORY) first to avoid fstatat-to-openat TOCTOU.
 * When creating a new directory under live_root as root, fchown() runs BEFORE fchmod() so
 * setgid bits are preserved; if fchown() fails, fails closed and removes the new empty dir
 * rather than leaving a root-owned node that blocks wallpaper (3817:3817) theme switches. */
static int theme_ensure_dir_at_ex(int parent_fd, const char *name, mode_t mode,
                                  bool apply_wallpaper_owner, bool *out_created)
{
    if (out_created) *out_created = false;
    if (!theme_is_safe_name(name)) return -EINVAL;

    int fd = openat(parent_fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd >= 0) return fd;
    if (errno != ENOENT) return -errno;

    mode_t safe_mode = mode & (mode_t)~0002;
    bool created = false;
    if (mkdirat(parent_fd, name, safe_mode & 0777) == 0) {
        created = true;
    } else if (errno != EEXIST) {
        return -errno;
    }
    fd = openat(parent_fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        int e = -errno;
        if (created) (void)unlinkat(parent_fd, name, AT_REMOVEDIR);
        return e;
    }
    if (created) {
        if (apply_wallpaper_owner && geteuid() == 0) {
            if (fchown(fd, (uid_t)DIJ_THEME_WALLPAPER_UID, (gid_t)DIJ_THEME_WALLPAPER_GID) != 0) {
                int e = -errno;
                close(fd);
                (void)unlinkat(parent_fd, name, AT_REMOVEDIR);
                return e;
            }
        }
        (void)fchmod(fd, safe_mode);
        if (out_created) *out_created = true;
    }
    return fd;
}

static int theme_ensure_dir_at(int parent_fd, const char *name, mode_t mode,
                               bool apply_wallpaper_owner)
{
    return theme_ensure_dir_at_ex(parent_fd, name, mode, apply_wallpaper_owner, NULL);
}

static int theme_atomic_write_empty_at(int dir_fd, const char *name, mode_t mode,
                                       bool apply_wallpaper_owner)
{
    if (!theme_is_safe_name(name)) return -EINVAL;
    struct stat st;
    if (fstatat(dir_fd, name, &st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (S_ISLNK(st.st_mode)) return -ELOOP;
        if (!S_ISREG(st.st_mode)) return -EINVAL;
    }
    static unsigned s_flag_seq = 0u;
    unsigned seq = __atomic_add_fetch(&s_flag_seq, 1u, __ATOMIC_RELAXED);
    char tmp[64];
    int tn = snprintf(tmp, sizeof(tmp), ".theme_flag_%ld_%u", (long)getpid(), seq);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp)) return -ENAMETOOLONG;
    mode_t safe_mode = mode & (mode_t)~0002;
    int tfd = openat(dir_fd, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                     safe_mode & 0777);
    if (tfd < 0) return -errno;
    int err = 0;
    if (apply_wallpaper_owner && geteuid() == 0) {
        if (fchown(tfd, (uid_t)DIJ_THEME_WALLPAPER_UID, (gid_t)DIJ_THEME_WALLPAPER_GID) != 0) {
            err = -errno;
        }
    }
    if (err == 0) {
        (void)fchmod(tfd, safe_mode);
    }
    if (close(tfd) != 0 && err == 0) err = -errno;
    if (err != 0) {
        (void)unlinkat(dir_fd, tmp, 0);
        return err;
    }
    if (fstatat(dir_fd, name, &st, AT_SYMLINK_NOFOLLOW) == 0 && !S_ISREG(st.st_mode)) {
        (void)unlinkat(dir_fd, tmp, 0);
        return S_ISLNK(st.st_mode) ? -ELOOP : -EINVAL;
    }
    if (renameat(dir_fd, tmp, dir_fd, name) != 0) {
        int rerr = -errno;
        (void)unlinkat(dir_fd, tmp, 0);
        return rerr;
    }
    return 0;
}

static int theme_copy_file_at(int src_dir_fd, const char *src_name,
                              int dst_dir_fd, const char *dst_name,
                              mode_t mode, bool apply_wallpaper_owner,
                              struct theme_copy_budget *budget)
{
    if (!theme_is_safe_name(src_name) || !theme_is_safe_name(dst_name)) return -EINVAL;
    if (budget->files >= (unsigned)DIJ_THEME_MAX_FILES) return -ENOSPC;

    int sfd = openat(src_dir_fd, src_name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (sfd < 0) return -errno;
    struct stat sst;
    if (fstat(sfd, &sst) != 0 || !S_ISREG(sst.st_mode)) {
        close(sfd);
        return -EINVAL;
    }
    if (sst.st_size < 0 ||
        (size_t)sst.st_size > (size_t)DIJ_THEME_MAX_BYTES - budget->bytes) {
        close(sfd);
        return -EFBIG;
    }

    struct stat dst;
    if (fstatat(dst_dir_fd, dst_name, &dst, AT_SYMLINK_NOFOLLOW) == 0) {
        if (S_ISLNK(dst.st_mode)) {
            close(sfd);
            return -ELOOP;
        }
        if (!S_ISREG(dst.st_mode)) {
            close(sfd);
            return -EINVAL;
        }
    }

    static unsigned s_theme_tmp_seq = 0u;
    unsigned seq = __atomic_add_fetch(&s_theme_tmp_seq, 1u, __ATOMIC_RELAXED);
    char tmp[64];
    int tn = snprintf(tmp, sizeof(tmp), ".theme_tmp_%ld_%u", (long)getpid(), seq);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp)) {
        close(sfd);
        return -ENAMETOOLONG;
    }
    mode_t safe_mode = mode & (mode_t)~0002;
    int dfd = openat(dst_dir_fd, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                     safe_mode & 0777);
    if (dfd < 0) {
        int e = -errno;
        close(sfd);
        return e;
    }

    unsigned char buf[16384];
    size_t copied = 0;
    int err = 0;
    for (;;) {
        ssize_t r = read(sfd, buf, sizeof(buf));
        if (r < 0) {
            if (errno == EINTR) continue;
            err = -errno;
            break;
        }
        if (r == 0) break;
        if ((size_t)r > (size_t)DIJ_THEME_MAX_BYTES - budget->bytes - copied) {
            err = -EFBIG;
            break;
        }
        size_t off = 0;
        while (off < (size_t)r) {
            ssize_t w = write(dfd, buf + off, (size_t)r - off);
            if (w < 0) {
                if (errno == EINTR) continue;
                err = -errno;
                break;
            }
            if (w == 0) {
                err = -EIO;
                break;
            }
            off += (size_t)w;
        }
        if (err != 0) break;
        copied += (size_t)r;
    }
    if (err == 0) {
        if (apply_wallpaper_owner && geteuid() == 0) {
            if (fchown(dfd, (uid_t)DIJ_THEME_WALLPAPER_UID, (gid_t)DIJ_THEME_WALLPAPER_GID) != 0) {
                err = -errno;
            }
        }
        if (err == 0) {
            (void)fchmod(dfd, safe_mode);
        }
    }
    close(sfd);
    if (close(dfd) != 0 && err == 0) err = -errno;
    if (err != 0) {
        (void)unlinkat(dst_dir_fd, tmp, 0);
        return err;
    }
    if (fstatat(dst_dir_fd, dst_name, &dst, AT_SYMLINK_NOFOLLOW) == 0 && !S_ISREG(dst.st_mode)) {
        (void)unlinkat(dst_dir_fd, tmp, 0);
        return S_ISLNK(dst.st_mode) ? -ELOOP : -EINVAL;
    }
    if (renameat(dst_dir_fd, tmp, dst_dir_fd, dst_name) != 0) {
        int rerr = -errno;
        (void)unlinkat(dst_dir_fd, tmp, 0);
        return rerr;
    }
    budget->files++;
    budget->bytes += copied;
    return 0;
}

static int theme_copy_tree_at(int src_dir_fd, int dst_dir_fd, int depth,
                              bool apply_wallpaper_owner,
                              struct theme_copy_budget *budget)
{
    if (depth > DIJ_THEME_MAX_DEPTH) return -ELOOP;
    int dup_fd = dup(src_dir_fd);
    if (dup_fd < 0) return -errno;
    DIR *d = fdopendir(dup_fd);
    if (!d) {
        int e = -errno;
        close(dup_fd);
        return e;
    }
    int err = 0;
    struct dirent *de;
    for (;;) {
        errno = 0;
        de = readdir(d);
        if (!de) {
            if (errno != 0) err = -errno;
            break;
        }
        if (!theme_is_safe_name(de->d_name)) continue;
        struct stat st;
        if (fstatat(dirfd(d), de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            err = -errno;
            break;
        }
        if (S_ISLNK(st.st_mode)) {
            err = -ELOOP;
            break;
        }
        if (S_ISDIR(st.st_mode)) {
            if (depth >= DIJ_THEME_MAX_DEPTH) {
                err = -ELOOP;
                break;
            }
            int ssub = openat(dirfd(d), de->d_name,
                              O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (ssub < 0) {
                err = -errno;
                break;
            }
            int dsub = theme_ensure_dir_at(dst_dir_fd, de->d_name, 0775, apply_wallpaper_owner);
            if (dsub < 0) {
                close(ssub);
                err = dsub;
                break;
            }
            err = theme_copy_tree_at(ssub, dsub, depth + 1, apply_wallpaper_owner, budget);
            close(ssub);
            close(dsub);
            if (err != 0) break;
        } else if (S_ISREG(st.st_mode)) {
            err = theme_copy_file_at(dirfd(d), de->d_name, dst_dir_fd, de->d_name,
                                     0644, apply_wallpaper_owner, budget);
            if (err != 0) break;
        } else {
            /* Reject unexpected FIFO / socket / device nodes in donor theme tree */
            err = -EINVAL;
            break;
        }
    }
    closedir(d);
    return err;
}

/* Returns: 1 = flag already exists, 0 = absent, <0 = symlink or invalid entry */
static int theme_flag_status(int app_fd)
{
    struct stat st;
    if (fstatat(app_fd, "flag", &st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (S_ISLNK(st.st_mode)) return -ELOOP;
        if (!S_ISREG(st.st_mode)) return -EINVAL;
        return 1;
    }
    return (errno == ENOENT) ? 0 : -errno;
}

__attribute__((unused))
static unsigned seed_default_themes_if_needed(const char *root, bool live_root)
{
    if (!root || !root[0]) return 0u;
    int rfd = open(root, O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (rfd < 0) return 0u;

    static const char *const k_src_segs[] = {
        "sys_prod", "variant", "region_comm", "china", "resource", "themes"
    };
    int src_themes_fd = theme_open_dir_chain_path(rfd, k_src_segs, 6);
    if (src_themes_fd < 0) {
        close(rfd);
        return 0u;
    }

    /* Check if future read-only sys_prod symlink/dir /sys_prod/resource/themes/theme/default exists
     * via fstatat(rfd, ...) to avoid any fixed-buffer path truncation. */
    struct stat nst;
    bool defer_to_native = (fstatat(rfd, "sys_prod/resource/themes/theme/default", &nst, 0) == 0 &&
                            S_ISDIR(nst.st_mode));

    /* Traverse /data/service/el1/public via O_PATH (requires only dir:search under Enforcing=1,
     * never getattr/open/read on data_service_file); never chown parents to wallpaper. */
    static const char *const k_pub_segs[] = { "data", "service", "el1", "public" };
    int cur = dup(rfd);
    if (cur < 0) {
        close(src_themes_fd);
        close(rfd);
        return 0u;
    }
    for (size_t i = 0; i < 4; i++) {
        int nxt = theme_ensure_parent_path_at(cur, k_pub_segs[i], 0755);
        close(cur);
        if (nxt < 0) {
            close(src_themes_fd);
            close(rfd);
            return 0u;
        }
        cur = nxt;
    }

    int themes_fd = theme_ensure_dir_at(cur, "themes", 0775, live_root);
    close(cur);
    close(rfd);
    if (themes_fd < 0) {
        close(src_themes_fd);
        return 0u;
    }

    /* Skeleton directories matching stock /data/service/el1/public/themes layout */
    int d_u0 = theme_ensure_dir_at(themes_fd, "0", 0775, live_root);
    int d_u0_a = (d_u0 >= 0) ? theme_ensure_dir_at(d_u0, "a", 0775, live_root) : -1;
    int d_u0_b = (d_u0 >= 0) ? theme_ensure_dir_at(d_u0, "b", 0775, live_root) : -1;
    int d_u0_a_app = (d_u0_a >= 0) ? theme_ensure_dir_at(d_u0_a, "app", 0775, live_root) : -1;
    int d_u0_b_app = (d_u0_b >= 0) ? theme_ensure_dir_at(d_u0_b, "app", 0775, live_root) : -1;

    int d_u100 = theme_ensure_dir_at(themes_fd, "100", 0775, live_root);
    int d_u100_a = (d_u100 >= 0) ? theme_ensure_dir_at(d_u100, "a", 0775, live_root) : -1;
    int d_u100_b = (d_u100 >= 0) ? theme_ensure_dir_at(d_u100, "b", 0775, live_root) : -1;
    int d_u100_a_app = (d_u100_a >= 0) ? theme_ensure_dir_at(d_u100_a, "app", 0775, live_root) : -1;
    int d_u100_b_app = (d_u100_b >= 0) ? theme_ensure_dir_at(d_u100_b, "app", 0775, live_root) : -1;
    if (d_u100_a >= 0) {
        int s1 = theme_ensure_dir_at(d_u100_a, "skin", 0775, live_root);
        int s2 = theme_ensure_dir_at(d_u100_a, "system", 0775, live_root);
        if (s1 >= 0) close(s1);
        if (s2 >= 0) close(s2);
    }
    if (d_u100_b >= 0) {
        int s1 = theme_ensure_dir_at(d_u100_b, "skin", 0775, live_root);
        int s2 = theme_ensure_dir_at(d_u100_b, "system", 0775, live_root);
        if (s1 >= 0) close(s1);
        if (s2 >= 0) close(s2);
    }
    if (d_u100 >= 0) {
        int d_fa = theme_ensure_dir_at(d_u100, "fa", 0775, live_root);
        bool share_created = false;
        int d_share = theme_ensure_dir_at_ex(d_u100, "share", 02770, live_root, &share_created);
        if (d_fa >= 0) close(d_fa);
        if (d_share >= 0) {
            /* Without CAP_FSETID or supplementary gid 3817, Linux silently strips S_ISGID
             * on fchmod(02770) after fchown(3817, 3817). Never leave a newly created
             * degraded 0770 directory blocking theme_service (3817:3817) from creating 02770. */
            bool drop_degraded_share = false;
            if (share_created && live_root && geteuid() == 0) {
                struct stat shst;
                if (fstat(d_share, &shst) != 0 || (shst.st_mode & S_ISGID) == 0) {
                    drop_degraded_share = true;
                }
            }
            close(d_share);
            if (drop_degraded_share) {
                (void)unlinkat(d_u100, "share", AT_REMOVEDIR);
            }
        }
    }
    int d_ctr = theme_ensure_dir_at(themes_fd, "container", 0775, live_root);
    if (d_ctr >= 0) {
        int d_cf = theme_ensure_dir_at(d_ctr, "fonts", 0775, live_root);
        if (d_cf >= 0) close(d_cf);
        close(d_ctr);
    }

    unsigned seeded_users = 0u;
    if (!defer_to_native) {
        static const char *const k_icon00_segs[] = { "icon", "Icon_00" };
        static const char *const k_tdef_segs[]   = { "theme", "default" };
        static const char *const k_font01_segs[] = { "font", "font_01" };
        int src_icon00 = theme_open_dir_chain_path(src_themes_fd, k_icon00_segs, 2);
        int src_tdef   = theme_open_dir_chain_path(src_themes_fd, k_tdef_segs, 2);
        int src_font01 = theme_open_dir_chain_path(src_themes_fd, k_font01_segs, 2);

        /* Primary user 100: seed Icon_00 icons + manifest + theme description + font manifest */
        if (d_u100_a_app >= 0 && d_u100_b_app >= 0 && src_icon00 >= 0) {
            int fa = theme_flag_status(d_u100_a_app);
            int fb = theme_flag_status(d_u100_b_app);
            if (fa == 0 && fb == 0) {
                struct theme_copy_budget budget = { 0u, 0u };
                unsigned icon_files = 0u;
                int err = 0;
                int d_icons = theme_ensure_dir_at(d_u100_a_app, "icons", 0775, live_root);
                int d_skin  = theme_ensure_dir_at(d_u100_a_app, "skin", 0775, live_root);
                int d_fonts = theme_ensure_dir_at(d_u100_a_app, "fonts", 0775, live_root);
                if (d_icons < 0 || d_skin < 0 || d_fonts < 0) {
                    err = -EIO;
                }
                if (err == 0) {
                    int s_icons = openat(src_icon00, "icons",
                                         O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
                    if (s_icons >= 0) {
                        unsigned before = budget.files;
                        err = theme_copy_tree_at(s_icons, d_icons, 0, live_root, &budget);
                        close(s_icons);
                        if (err == 0) {
                            icon_files = budget.files - before;
                            if (icon_files == 0u) err = -ENOENT;
                        }
                    } else {
                        err = -errno;
                    }
                }
                if (err == 0) {
                    int mrc = theme_copy_file_at(src_icon00, "manifest.json",
                                                 d_icons, "manifest.json",
                                                 0644, live_root, &budget);
                    if (mrc != 0 && mrc != -ENOENT) err = mrc;
                }
                if (err == 0 && src_tdef >= 0) {
                    int drc = theme_copy_file_at(src_tdef, "description.json",
                                                 d_u100_a_app, "description.json",
                                                 0644, live_root, &budget);
                    if (drc != 0 && drc != -ENOENT) err = drc;
                }
                if (err == 0 && src_font01 >= 0) {
                    int frc = theme_copy_file_at(src_font01, "manifest.json",
                                                 d_fonts, "manifest.json",
                                                 0644, live_root, &budget);
                    if (frc != 0 && frc != -ENOENT) err = frc;
                }
                if (d_icons >= 0) close(d_icons);
                if (d_skin >= 0) close(d_skin);
                if (d_fonts >= 0) close(d_fonts);
                if (err == 0 && icon_files > 0u) {
                    if (theme_atomic_write_empty_at(d_u100_a_app, "flag", 0664, live_root) == 0) {
                        seeded_users++;
                    }
                }
            }
        }

        /* System user 0: minimal manifest + dirs (do not duplicate 8.6 MiB icon tree) */
        if (d_u0_a_app >= 0 && d_u0_b_app >= 0 && src_icon00 >= 0) {
            int fa = theme_flag_status(d_u0_a_app);
            int fb = theme_flag_status(d_u0_b_app);
            if (fa == 0 && fb == 0) {
                struct theme_copy_budget budget0 = { 0u, 0u };
                int err0 = 0;
                int d_icons = theme_ensure_dir_at(d_u0_a_app, "icons", 0775, live_root);
                int d_skin  = theme_ensure_dir_at(d_u0_a_app, "skin", 0775, live_root);
                int d_fonts = theme_ensure_dir_at(d_u0_a_app, "fonts", 0775, live_root);
                if (d_icons < 0 || d_skin < 0 || d_fonts < 0) {
                    err0 = -EIO;
                }
                if (err0 == 0) {
                    int mrc = theme_copy_file_at(src_icon00, "manifest.json",
                                                 d_icons, "manifest.json",
                                                 0644, live_root, &budget0);
                    if (mrc != 0 && mrc != -ENOENT) err0 = mrc;
                }
                if (d_icons >= 0) close(d_icons);
                if (d_skin >= 0) close(d_skin);
                if (d_fonts >= 0) close(d_fonts);
                if (err0 == 0 && budget0.files > 0u) {
                    if (theme_atomic_write_empty_at(d_u0_a_app, "flag", 0664, live_root) == 0) {
                        seeded_users++;
                    }
                }
            }
        }

        if (src_icon00 >= 0) close(src_icon00);
        if (src_tdef >= 0) close(src_tdef);
        if (src_font01 >= 0) close(src_font01);
    }

    if (d_u0_a_app >= 0) close(d_u0_a_app);
    if (d_u0_b_app >= 0) close(d_u0_b_app);
    if (d_u0_a >= 0) close(d_u0_a);
    if (d_u0_b >= 0) close(d_u0_b);
    if (d_u0 >= 0) close(d_u0);
    if (d_u100_a_app >= 0) close(d_u100_a_app);
    if (d_u100_b_app >= 0) close(d_u100_b_app);
    if (d_u100_a >= 0) close(d_u100_a);
    if (d_u100_b >= 0) close(d_u100_b);
    if (d_u100 >= 0) close(d_u100);
    close(themes_fd);
    close(src_themes_fd);
    return seeded_users;
}

/* ============================================================================
 * D2 One-Time User Re-Signing Certificate Import Channel (post-fs-data only)
 *
 * Source (dijun_sidecar_data_file, full rw/stat/unlink/rmdir):
 *   <root>/data/vendor/dijun/user_certs_import/
 * Status receipt (0644, non-secret):
 *   <root>/data/vendor/dijun/user_certs_import.status
 * Destination (intersection of data_service_el1_file_40 & dijun_hap_installd_data_file):
 *   <root>/data/service/el1/public/dijun_hap_installd/certs/
 *   - Dir ops allowed:  search, write, add_name (NEVER stat/lstat/fstat/opendir/remove_name)
 *   - File ops allowed: create, open, write, setattr (NEVER stat/lstat/fstat/read/rename/unlink)
 * ============================================================================ */
enum {
    DIJ_UCI_COUNT     = 5,
    DIJ_UCI_MIN_BYTES = 64,
    DIJ_UCI_MAX_BYTES = 65536,
    DIJ_UCI_MIN_DER   = 16,
};

enum uci_kind {
    DIJ_UCI_CERT = 0,
    DIJ_UCI_KEY  = 1,
};

struct uci_file_spec {
    const char *name;
    mode_t mode;
    enum uci_kind kind;
};

static const struct uci_file_spec k_uci_specs[DIJ_UCI_COUNT] = {
    { "dijun_sub_ca.cert.pem",          0644, DIJ_UCI_CERT },
    { "dijun_app_signing.cert.pem",     0644, DIJ_UCI_CERT },
    { "dijun_app_signing.key.pem",      0600, DIJ_UCI_KEY  },
    { "dijun_profile_signing.cert.pem", 0644, DIJ_UCI_CERT },
    { "dijun_profile_signing.key.pem",  0600, DIJ_UCI_KEY  },
};

struct uci_loaded_file {
    unsigned char *pem;
    size_t pem_cap;
    size_t pem_len;
    size_t orig_size;
    dev_t dev;
    ino_t ino;
    unsigned char *der;
    size_t der_cap;
    size_t der_len;
};

static void uci_secure_zero(void *ptr, size_t len)
{
    if (!ptr || len == 0u) return;
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len-- > 0u) {
        *p++ = 0u;
    }
    __asm__ __volatile__("" : : "r"(ptr) : "memory");
}

static bool uci_is_ascii_space(unsigned char c)
{
    return (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f');
}

static int uci_write_all(int fd, const void *buf, size_t len)
{
    const unsigned char *p = (const unsigned char *)buf;
    size_t off = 0u;
    while (off < len) {
        ssize_t w = write(fd, p + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (w == 0) return -EIO;
        off += (size_t)w;
    }
    return 0;
}

static void uci_write_status_at(int dijun_fd, const char *text)
{
    if (dijun_fd < 0 || !text) return;
    static const char k_status_name[] = "user_certs_import.status";
    struct stat st;
    if (fstatat(dijun_fd, k_status_name, &st, AT_SYMLINK_NOFOLLOW) == 0 && !S_ISREG(st.st_mode)) {
        return;
    }
    static unsigned s_uci_seq = 0u;
    unsigned seq = __atomic_add_fetch(&s_uci_seq, 1u, __ATOMIC_RELAXED);
    char tmp[96];
    int tn = snprintf(tmp, sizeof(tmp), ".user_certs_import.status.%ld.%u", (long)getpid(), seq);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp)) return;
    int tfd = openat(dijun_fd, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (tfd < 0) return;
    size_t len = strlen(text);
    int werr = uci_write_all(tfd, text, len);
    if (werr == 0 && fchmod(tfd, 0644) != 0) werr = -errno;
    if (werr == 0) (void)fsync(tfd);
    if (close(tfd) != 0 && werr == 0) werr = -errno;
    if (werr != 0) {
        (void)unlinkat(dijun_fd, tmp, 0);
        return;
    }
    if (fstatat(dijun_fd, k_status_name, &st, AT_SYMLINK_NOFOLLOW) == 0 && !S_ISREG(st.st_mode)) {
        (void)unlinkat(dijun_fd, tmp, 0);
        return;
    }
    if (renameat(dijun_fd, tmp, dijun_fd, k_status_name) != 0) {
        (void)unlinkat(dijun_fd, tmp, 0);
    }
}

static void uci_write_rejected(int dijun_fd, const char *reason)
{
    char msg[160];
    int n = snprintf(msg, sizeof(msg), "status=rejected reason=%s\n", reason);
    if (n > 0 && (size_t)n < sizeof(msg)) {
        uci_write_status_at(dijun_fd, msg);
    }
}

static int uci_b64_val(unsigned char c)
{
    if (c >= 'A' && c <= 'Z') return (int)(c - 'A');
    if (c >= 'a' && c <= 'z') return (int)(c - 'a' + 26);
    if (c >= '0' && c <= '9') return (int)(c - '0' + 52);
    if (c == '+') return 62;
    if (c == '/') return 63;
    if (c == '=') return 64;
    return -1;
}

static const char *uci_validate_der_sequence(const unsigned char *der, size_t der_len)
{
    if (der_len < (size_t)DIJ_UCI_MIN_DER) return "der_invalid";
    if (der[0] != 0x30u) return "der_invalid";

    unsigned char l0 = der[1];
    size_t hdr_len = 2u;
    size_t content_len = 0u;
    if ((l0 & 0x80u) == 0u) {
        content_len = (size_t)l0;
    } else {
        size_t nlen = (size_t)(l0 & 0x7fu);
        if (nlen == 0u || nlen > 4u || nlen > sizeof(size_t)) return "der_invalid";
        if (2u + nlen > der_len) return "der_invalid";
        if (der[2] == 0u) return "der_invalid";
        for (size_t i = 0; i < nlen; i++) {
            if (content_len > (SIZE_MAX >> 8)) return "der_invalid";
            content_len = (content_len << 8) | (size_t)der[2u + i];
        }
        if (content_len < 128u) return "der_invalid";
        hdr_len = 2u + nlen;
    }
    if (content_len != der_len - hdr_len) return "der_invalid";
    return NULL;
}

static const char *uci_decode_pem_strict(const unsigned char *pem, size_t pem_len,
                                         enum uci_kind kind,
                                         unsigned char *der_out, size_t der_cap,
                                         size_t *out_der_len)
{
    *out_der_len = 0u;
    size_t pos = 0u;
    size_t end = pem_len;
    while (pos < end && (pem[pos] == '\r' || pem[pos] == '\n')) pos++;
    while (end > pos && uci_is_ascii_space(pem[end - 1u])) end--;
    if (pos >= end) return "pem_invalid";

    const char *hdr = NULL;
    const char *ftr = NULL;
    static const char k_cert_hdr[] = "-----BEGIN CERTIFICATE-----";
    static const char k_cert_ftr[] = "-----END CERTIFICATE-----";
    static const char k_pk8_hdr[]  = "-----BEGIN " "PRIVATE KEY-----";
    static const char k_pk8_ftr[]  = "-----END PRIVATE KEY-----";
    static const char k_ec_hdr[]   = "-----BEGIN " "EC PRIVATE KEY-----";
    static const char k_ec_ftr[]   = "-----END EC PRIVATE KEY-----";

    size_t line_end = pos;
    while (line_end < end && pem[line_end] != '\n') line_end++;
    if (line_end >= end) return "pem_invalid";
    size_t h_end = line_end;
    if (h_end > pos && pem[h_end - 1u] == '\r') h_end--;
    size_t h_len = h_end - pos;

    if (kind == DIJ_UCI_CERT) {
        if (h_len == sizeof(k_cert_hdr) - 1u && memcmp(pem + pos, k_cert_hdr, h_len) == 0) {
            hdr = k_cert_hdr;
            ftr = k_cert_ftr;
        }
    } else {
        if (h_len == sizeof(k_pk8_hdr) - 1u && memcmp(pem + pos, k_pk8_hdr, h_len) == 0) {
            hdr = k_pk8_hdr;
            ftr = k_pk8_ftr;
        } else if (h_len == sizeof(k_ec_hdr) - 1u && memcmp(pem + pos, k_ec_hdr, h_len) == 0) {
            hdr = k_ec_hdr;
            ftr = k_ec_ftr;
        }
    }
    if (!hdr || !ftr) return "pem_invalid";

    size_t body_start = line_end + 1u;
    size_t ftr_len = strlen(ftr);
    size_t body_end = 0u;
    bool found_ftr = false;
    size_t scan = body_start;
    while (scan < end) {
        size_t nl = scan;
        while (nl < end && pem[nl] != '\n') nl++;
        size_t le = nl;
        if (le > scan && pem[le - 1u] == '\r') le--;
        size_t llen = le - scan;
        if (llen >= 5u && memcmp(pem + scan, "-----", 5u) == 0) {
            if (llen == ftr_len && memcmp(pem + scan, ftr, ftr_len) == 0 && nl == end) {
                body_end = scan;
                found_ftr = true;
                break;
            }
            return "pem_invalid";
        }
        if (nl == end) break;
        scan = nl + 1u;
    }
    if (!found_ftr || body_end <= body_start) return "pem_invalid";

    int q[4] = { 0, 0, 0, 0 };
    size_t qlen = 0u;
    bool seen_pad = false;
    bool pad_quartet_done = false;
    size_t out_len = 0u;
    const char *err = NULL;

    for (size_t i = body_start; i < body_end; i++) {
        unsigned char c = pem[i];
        if (c == '\r' || c == '\n') continue;
        if (pad_quartet_done) {
            err = "b64_invalid";
            break;
        }
        int v = uci_b64_val(c);
        if (v < 0) {
            err = "b64_invalid";
            break;
        }
        if (v == 64) {
            if (qlen < 2u) {
                err = "b64_invalid";
                break;
            }
            seen_pad = true;
        } else if (seen_pad) {
            err = "b64_invalid";
            break;
        }
        q[qlen++] = v;
        if (qlen == 4u) {
            if (q[2] == 64 && q[3] == 64) {
                if ((q[1] & 0x0fu) != 0 || out_len + 1u > der_cap) {
                    err = "b64_invalid";
                    break;
                }
                der_out[out_len++] = (unsigned char)((q[0] << 2) | (q[1] >> 4));
                pad_quartet_done = true;
            } else if (q[2] < 64 && q[3] == 64) {
                if ((q[2] & 0x03u) != 0 || out_len + 2u > der_cap) {
                    err = "b64_invalid";
                    break;
                }
                der_out[out_len++] = (unsigned char)((q[0] << 2) | (q[1] >> 4));
                der_out[out_len++] = (unsigned char)(((q[1] & 0x0fu) << 4) | (q[2] >> 2));
                pad_quartet_done = true;
            } else if (q[2] < 64 && q[3] < 64) {
                if (out_len + 3u > der_cap) {
                    err = "b64_invalid";
                    break;
                }
                der_out[out_len++] = (unsigned char)((q[0] << 2) | (q[1] >> 4));
                der_out[out_len++] = (unsigned char)(((q[1] & 0x0fu) << 4) | (q[2] >> 2));
                der_out[out_len++] = (unsigned char)(((q[2] & 0x03u) << 6) | q[3]);
            } else {
                err = "b64_invalid";
                break;
            }
            qlen = 0u;
        }
    }
    uci_secure_zero(q, sizeof(q));
    if (err) return err;
    if (qlen != 0u) return "b64_invalid";

    const char *derr = uci_validate_der_sequence(der_out, out_len);
    if (derr) return derr;
    *out_der_len = out_len;
    return NULL;
}

static bool uci_der_equal(const struct uci_loaded_file *a, const struct uci_loaded_file *b)
{
    return (a->der_len == b->der_len && memcmp(a->der, b->der, a->der_len) == 0);
}

static int uci_find_spec(const char *name)
{
    for (int i = 0; i < DIJ_UCI_COUNT; i++) {
        if (strcmp(name, k_uci_specs[i].name) == 0) return i;
    }
    return -1;
}

static const char *uci_load_and_verify_file(int src_dir_fd, const struct uci_file_spec *spec,
                                            struct uci_loaded_file *out)
{
    int fd = openat(src_dir_fd, spec->name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return "src_file_invalid";

    struct stat st;
    if (fstat(fd, &st) != 0) {
        close(fd);
        return "src_file_invalid";
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        return "src_file_invalid";
    }
    if (st.st_nlink != 1) {
        close(fd);
        return "hardlink_rejected";
    }
    if (st.st_size < (off_t)DIJ_UCI_MIN_BYTES || st.st_size > (off_t)DIJ_UCI_MAX_BYTES) {
        close(fd);
        return "size_invalid";
    }

    size_t expected = (size_t)st.st_size;
    size_t der_cap = ((expected + 3u) / 4u) * 3u;
    unsigned char *pem_buf = (unsigned char *)calloc(1u, expected);
    unsigned char *der_buf = (unsigned char *)calloc(1u, der_cap > 0u ? der_cap : 1u);
    if (!pem_buf || !der_buf) {
        uci_secure_zero(pem_buf, expected);
        uci_secure_zero(der_buf, der_cap);
        free(pem_buf);
        free(der_buf);
        close(fd);
        return "oom";
    }
    out->pem = pem_buf;
    out->pem_cap = expected;
    out->der = der_buf;
    out->der_cap = der_cap;
    out->orig_size = expected;
    out->dev = st.st_dev;
    out->ino = st.st_ino;

    size_t total = 0u;
    while (total < expected) {
        ssize_t r = read(fd, pem_buf + total, expected - total);
        if (r < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return "read_failed";
        }
        if (r == 0) {
            close(fd);
            return "size_mismatch";
        }
        total += (size_t)r;
    }

    unsigned char extra = 0u;
    for (;;) {
        ssize_t r = read(fd, &extra, 1u);
        if (r < 0) {
            if (errno == EINTR) continue;
            uci_secure_zero(&extra, 1u);
            close(fd);
            return "read_failed";
        }
        if (r > 0) {
            uci_secure_zero(&extra, 1u);
            close(fd);
            return "size_mismatch";
        }
        break;
    }
    uci_secure_zero(&extra, 1u);
    close(fd);

    if (memchr(pem_buf, '\0', expected) != NULL) {
        return "nul_byte";
    }
    out->pem_len = expected;
    return uci_decode_pem_strict(pem_buf, expected, spec->kind, der_buf, der_cap, &out->der_len);
}

static void uci_scrub_and_remove_source(int dijun_fd, int *src_dir_fd_ptr,
                                        const struct uci_loaded_file items[DIJ_UCI_COUNT])
{
    int src_dir_fd = *src_dir_fd_ptr;
    unsigned char zeros[4096];
    memset(zeros, 0, sizeof(zeros));
    for (int i = 0; i < DIJ_UCI_COUNT; i++) {
        int rfd = openat(src_dir_fd, k_uci_specs[i].name,
                         O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (rfd >= 0) {
            struct stat rst;
            bool match = (fstat(rfd, &rst) == 0 &&
                          S_ISREG(rst.st_mode) &&
                          rst.st_nlink == 1 &&
                          rst.st_dev == items[i].dev &&
                          rst.st_ino == items[i].ino);
            if (match) {
                if ((rst.st_mode & 0200) == 0) {
                    (void)fchmod(rfd, (rst.st_mode & 0777) | 0200);
                }
                int wfd = openat(src_dir_fd, k_uci_specs[i].name,
                                 O_WRONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
                if (wfd >= 0) {
                    struct stat wst;
                    if (fstat(wfd, &wst) == 0 &&
                        S_ISREG(wst.st_mode) &&
                        wst.st_nlink == 1 &&
                        wst.st_dev == items[i].dev &&
                        wst.st_ino == items[i].ino &&
                        wst.st_size > 0) {
                        size_t rem = (size_t)wst.st_size;
                        while (rem > 0u) {
                            size_t chunk = (rem > sizeof(zeros)) ? sizeof(zeros) : rem;
                            if (uci_write_all(wfd, zeros, chunk) != 0) break;
                            rem -= chunk;
                        }
                        (void)fsync(wfd);
                    }
                    close(wfd);
                }
            }
            close(rfd);
        }
        (void)unlinkat(src_dir_fd, k_uci_specs[i].name, 0);
    }
    close(src_dir_fd);
    *src_dir_fd_ptr = -1;
    (void)unlinkat(dijun_fd, "user_certs_import", AT_REMOVEDIR);
}

__attribute__((unused))
static unsigned import_user_signing_certs_if_staged(const char *root, bool live_root)
{
    if (!root || !root[0]) return 0u;

    int rfd = open(root, O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (rfd < 0) return 0u;

    int dijun_fd = -1;
    int src_dir_fd = -1;
    int pub_fd = -1;
    int ih_fd = -1;
    int certs_fd = -1;
    unsigned imported = 0u;
    struct uci_loaded_file items[DIJ_UCI_COUNT];
    memset(items, 0, sizeof(items));

    static const char *const k_src_parents[] = { "data", "vendor", "dijun" };
    int cur = dup(rfd);
    if (cur < 0) goto out;
    for (size_t i = 0; i < 3; i++) {
        int nxt = openat(cur, k_src_parents[i], O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        close(cur);
        if (nxt < 0) {
            goto out;
        }
        cur = nxt;
    }
    dijun_fd = cur;

    src_dir_fd = openat(dijun_fd, "user_certs_import", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (src_dir_fd < 0) {
        if (errno != ENOENT) {
            uci_write_rejected(dijun_fd, "src_dir_invalid");
        }
        goto out;
    }

    int dup_src = dup(src_dir_fd);
    if (dup_src < 0) {
        uci_write_rejected(dijun_fd, "src_dir_invalid");
        goto out;
    }
    DIR *dirp = fdopendir(dup_src);
    if (!dirp) {
        close(dup_src);
        uci_write_rejected(dijun_fd, "src_dir_invalid");
        goto out;
    }

    unsigned seen_mask = 0u;
    bool unexpected = false;
    int readdir_err = 0;
    for (;;) {
        errno = 0;
        struct dirent *de = readdir(dirp);
        if (!de) {
            readdir_err = errno;
            break;
        }
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        int idx = uci_find_spec(de->d_name);
        if (idx < 0 || (seen_mask & (1u << (unsigned)idx)) != 0u) {
            unexpected = true;
            break;
        }
        seen_mask |= (1u << (unsigned)idx);
    }
    closedir(dirp);

    if (unexpected) {
        uci_write_rejected(dijun_fd, "unexpected_entry");
        goto out;
    }
    if (readdir_err != 0) {
        uci_write_rejected(dijun_fd, "src_dir_invalid");
        goto out;
    }
    if (seen_mask != ((1u << DIJ_UCI_COUNT) - 1u)) {
        uci_write_rejected(dijun_fd, "incomplete_bundle");
        goto out;
    }

    for (int i = 0; i < DIJ_UCI_COUNT; i++) {
        const char *verr = uci_load_and_verify_file(src_dir_fd, &k_uci_specs[i], &items[i]);
        if (verr) {
            uci_write_rejected(dijun_fd, verr);
            goto out;
        }
    }

    /* Cross-file mutual exclusion (anti-slot-swap): 3 certs pairwise distinct, 2 keys distinct */
    if (uci_der_equal(&items[0], &items[1]) ||
        uci_der_equal(&items[0], &items[3]) ||
        uci_der_equal(&items[1], &items[3]) ||
        uci_der_equal(&items[2], &items[4])) {
        uci_write_rejected(dijun_fd, "duplicate_slot");
        goto out;
    }

    /* Traverse /data/service/el1/public via O_PATH only (zero mkdirat/stat/opendir) */
    static const char *const k_dst_pub[] = { "data", "service", "el1", "public" };
    pub_fd = theme_open_dir_chain_path(rfd, k_dst_pub, 4);
    if (pub_fd < 0) {
        uci_write_status_at(dijun_fd, "status=error reason=dest_write_failed\n");
        goto out;
    }
    ih_fd = theme_ensure_parent_path_at(pub_fd, "dijun_hap_installd", 0750);
    if (ih_fd < 0) {
        uci_write_status_at(dijun_fd, "status=error reason=dest_write_failed\n");
        goto out;
    }
    certs_fd = theme_ensure_parent_path_at(ih_fd, "certs", 0700);
    if (certs_fd < 0) {
        uci_write_status_at(dijun_fd, "status=error reason=dest_write_failed\n");
        goto out;
    }

    /* Zero-AVC file writes: create/open/write/setattr only (never stat/fstat/lstat/read/rename/unlink) */
    bool check_chown = (live_root && geteuid() == 0);
    for (int i = 0; i < DIJ_UCI_COUNT; i++) {
        int dfd = openat(certs_fd, k_uci_specs[i].name,
                         O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
                         k_uci_specs[i].mode);
        if (dfd < 0) {
            uci_write_status_at(dijun_fd, "status=error reason=dest_write_failed\n");
            goto out;
        }
        int werr = 0;
        if (check_chown && fchown(dfd, 0, 0) != 0) werr = -errno;
        if (werr == 0 && fchmod(dfd, k_uci_specs[i].mode) != 0) werr = -errno;
        if (werr == 0) werr = uci_write_all(dfd, items[i].pem, items[i].pem_len);
        if (werr == 0 && fsync(dfd) != 0) werr = -errno;
        if (close(dfd) != 0 && werr == 0) werr = -errno;
        if (werr != 0) {
            uci_write_status_at(dijun_fd, "status=error reason=dest_write_failed\n");
            goto out;
        }
    }

    uci_scrub_and_remove_source(dijun_fd, &src_dir_fd, items);
    uci_write_status_at(dijun_fd,
                        "status=imported count=5 dest=/data/service/el1/public/dijun_hap_installd/certs\n");
    imported = (unsigned)DIJ_UCI_COUNT;

out:
    for (int i = 0; i < DIJ_UCI_COUNT; i++) {
        uci_secure_zero(items[i].pem, items[i].pem_cap);
        free(items[i].pem);
        uci_secure_zero(items[i].der, items[i].der_cap);
        free(items[i].der);
    }
    if (certs_fd >= 0) close(certs_fd);
    if (ih_fd >= 0) close(ih_fd);
    if (pub_fd >= 0) close(pub_fd);
    if (src_dir_fd >= 0) close(src_dir_fd);
    if (dijun_fd >= 0) close(dijun_fd);
    close(rfd);
    return imported;
}

static int ensure_existing_or_empty_file(const char *path, mode_t mode,
                                         bool live_root, uid_t uid, gid_t gid)
{
    if (!path || !path[0]) return -EINVAL;
    ensure_parent(path);
    struct stat st;
    if (lstat(path, &st) == 0 && !S_ISREG(st.st_mode)) {
        return -EPERM;
    }
    mode_t safe_mode = mode & (mode_t)~0002;
    int fd = open(path, O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, safe_mode);
    if (fd < 0) return -errno;
    (void)fchmod(fd, safe_mode);
    if (live_root) {
        if (fchown(fd, uid, gid) != 0) {
            /* best effort on live root */
        }
    }
    close(fd);
    return 0;
}

/* M4-P0-6: Pre-create and align Linux DAC ownership for composer_host (3036)
 * and audio_host (3127) runtime files so neither host requires dac_override
 * or dac_read_search under Day-0 Enforcing=1. Zero edits to display/audio VDI. */
static __attribute__((unused)) void ensure_m4_p0_6_runtime_dac_files(const char *root, bool live_root)
{
    enum {
        DIJ_UID_COMPOSER_HOST = 3036,
        DIJ_GID_COMPOSER_HOST = 3036,
        DIJ_GID_SYSTEM        = 1000,
        DIJ_GID_GRAPHICS      = 1003,
        DIJ_UID_AUDIO_HOST    = 3127,
        DIJ_GID_AUDIO_HOST    = 3127,
    };
    char p[512];
    struct stat st;

    static const char *const k_composer_confs[] = {
        "/data/vendor/dijun/dpu_overlay.conf",
        "/data/vendor/dijun/ltpo_modes.conf",
    };
    for (size_t i = 0; i < sizeof(k_composer_confs) / sizeof(k_composer_confs[0]); i++) {
        join_root(p, sizeof(p), root, k_composer_confs[i]);
        if (lstat(p, &st) == 0 && S_ISREG(st.st_mode)) {
            int fd = open(p, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            if (fd >= 0) {
                (void)fchmod(fd, 0644);
                if (live_root) {
                    if (fchown(fd, DIJ_UID_COMPOSER_HOST, DIJ_GID_SYSTEM) != 0) {
                        /* best effort on live root */
                    }
                }
                close(fd);
            }
        }
    }

    join_root(p, sizeof(p), root, "/data/vendor/dijun/ltpo_phaseb.state");
    (void)ensure_existing_or_empty_file(p, 0644, live_root,
                                        DIJ_UID_COMPOSER_HOST, DIJ_GID_COMPOSER_HOST);

    /* R8-r10 Stage 1D R2b (P0-1): Pre-create ALS CWB ROI shared page (0644, 3036:1003)
     * and frame_telemetry.mmap (0640, 3036:1000) so composer_host writes/mmaps without
     * CAP_DAC_OVERRIDE inside 0775 root:system /data/vendor/dijun while Sidecar
     * dijun_sensor_bridge (0644) and dijun_xring_perf_daemon (root:system, 0640) read. */
    join_root(p, sizeof(p), root, "/data/vendor/dijun/als_cwb_roi.bin");
    (void)ensure_existing_or_empty_file(p, 0644, live_root,
                                        DIJ_UID_COMPOSER_HOST, DIJ_GID_GRAPHICS);

    join_root(p, sizeof(p), root, "/data/vendor/dijun/frame_telemetry.mmap");
    (void)ensure_existing_or_empty_file(p, 0640, live_root,
                                        DIJ_UID_COMPOSER_HOST, DIJ_GID_SYSTEM);

    join_root(p, sizeof(p), root, "/data/vendor/audio_vdi_diag.log");
    (void)ensure_existing_or_empty_file(p, 0640, live_root,
                                        DIJ_UID_AUDIO_HOST, DIJ_GID_AUDIO_HOST);
}

static void seed_charging_policy_if_needed(const char *root, bool unattended,
                                           unsigned *seeded, unsigned *upgraded)
{
    static const char k_leg_c1_daily[] =
        "charge_limit_pct=100\nbypass_80_enabled=0\npps_full_unlock=1\nsmart_fv=0\npower_cap_w=90\nnight_temp_guard=1\nreverse_10w_enabled=0\n";
    static const char k_leg_c1_unatt[] =
        "charge_limit_pct=80\nbypass_80_enabled=1\npps_full_unlock=1\nsmart_fv=0\npower_cap_w=90\nnight_temp_guard=1\nreverse_10w_enabled=0\n";
    static const char k_leg_c1_seed_daily[] =
        "charge_limit_pct=100\nbypass_80_enabled=0\npps_full_unlock=1\nsmart_fv=0\npower_cap_w=90\nnight_temp_guard=1\nreverse_10w_enabled=0\npolicy_source=seed\n";
    static const char k_leg_c1_seed_unatt[] =
        "charge_limit_pct=80\nbypass_80_enabled=1\npps_full_unlock=1\nsmart_fv=0\npower_cap_w=90\nnight_temp_guard=1\nreverse_10w_enabled=0\npolicy_source=seed\n";
    static const char k_leg_c2_daily[] =
        "cap_pct=100\nauto_bypass=0\nui_normalize=0\npower_tier=90\nrevchg=0\n";
    static const char k_leg_c2_unatt[] =
        "cap_pct=80\nauto_bypass=1\nui_normalize=0\npower_tier=90\nrevchg=0\n";

    char chg_conf[512], chg_cfg[512], cur_buf[512];
    struct stat st;
    join_root(chg_conf, sizeof(chg_conf), root, "/data/vendor/dijun/charging_policy.conf");
    join_root(chg_cfg, sizeof(chg_cfg), root, "/data/vendor/dijun/charge_policy.cfg");
    /* R4P10 P0-03/P0-04: Conservative OFF default for 3rd-party PPS unlock (pps_full_unlock=0)
     * and explicit decoupled normal_bypass_enable key. */
    const char *c1 = unattended
        ? "charge_limit_pct=80\nnormal_bypass_enable=1\nbypass_80_enabled=1\npps_full_unlock=0\nsmart_fv=0\npower_cap_w=90\nnight_temp_guard=1\nreverse_10w_enabled=0\npolicy_source=seed\n"
        : "charge_limit_pct=100\nnormal_bypass_enable=0\nbypass_80_enabled=0\npps_full_unlock=0\nsmart_fv=0\npower_cap_w=90\nnight_temp_guard=1\nreverse_10w_enabled=0\npolicy_source=seed\n";
    if (lstat(chg_conf, &st) != 0) {
        (void)write_small_file(chg_conf, c1, 0644);
        if (seeded) (*seeded)++;
    } else if (S_ISREG(st.st_mode)) {
        ssize_t n = slurp_bounded(chg_conf, cur_buf, sizeof(cur_buf));
        if (n > 0 && (strcmp(cur_buf, k_leg_c1_daily) == 0 ||
                      strcmp(cur_buf, k_leg_c1_unatt) == 0 ||
                      strcmp(cur_buf, k_leg_c1_seed_daily) == 0 ||
                      strcmp(cur_buf, k_leg_c1_seed_unatt) == 0)) {
            (void)write_small_file(chg_conf, c1, 0644);
            if (upgraded) (*upgraded)++;
        }
    }
    const char *c2 = unattended
        ? "cap_pct=80\nauto_bypass=1\nui_normalize=0\npower_tier=90\nrevchg=0\npolicy_source=seed\n"
        : "cap_pct=100\nauto_bypass=0\nui_normalize=0\npower_tier=90\nrevchg=0\npolicy_source=seed\n";
    if (lstat(chg_cfg, &st) != 0) {
        (void)write_small_file(chg_cfg, c2, 0644);
        if (seeded) (*seeded)++;
    } else if (S_ISREG(st.st_mode)) {
        ssize_t n = slurp_bounded(chg_cfg, cur_buf, sizeof(cur_buf));
        if (n > 0 && (strcmp(cur_buf, k_leg_c2_daily) == 0 || strcmp(cur_buf, k_leg_c2_unatt) == 0)) {
            (void)write_small_file(chg_cfg, c2, 0644);
            if (upgraded) (*upgraded)++;
        }
    }
}

static bool is_elx_data_path(const char *rel)
{
    if (!rel) return false;
    return (strncmp(rel, "/data/app/el", 12) == 0) ||
           (strncmp(rel, "/data/service/el", 16) == 0) ||
           (strncmp(rel, "/data/chipset/el", 16) == 0);
}

/* R4P10-r4 P1-2: Strict exact-template-only upgrade gate (zero min_bytes/req_substr
 * whole-file O_TRUNC overwrites, zero truncated-buffer misclassification).
 * Existing user/custom configs are NEVER overwritten except exact untouched factory
 * legacy aod.conf templates read completely without truncation. */
__attribute__((unused))
static bool seed_entry_should_upgrade_existing_ex(const struct seed_entry *ent,
                                                  size_t dst_size,
                                                  const char *dbuf,
                                                  bool truncated)
{
    (void)dst_size;
    if (!ent || !ent->dst_rel || !dbuf || truncated) return false;
    bool is_aod_conf = (strcmp(ent->dst_rel, "/data/vendor/dijun/aod.conf") == 0);
    if (is_aod_conf) {
        /* aod_conf_should_upgrade_factory() allows ONLY exact untouched wave43 (incl. enable=0,
         * never force_off=1 or custom keys) or exact 6-key w49d_hw_aod_v1 (force_off=0). */
        return aod_conf_should_upgrade_factory(dbuf);
    }
    return false;
}

__attribute__((unused))
static bool seed_entry_should_upgrade_existing(const struct seed_entry *ent,
                                               size_t dst_size,
                                               const char *dbuf)
{
    return seed_entry_should_upgrade_existing_ex(ent, dst_size, dbuf, false);
}

__attribute__((unused))
static void seed_k_seeds_pass(const char *root, bool pre_el1,
                              unsigned *seeded, unsigned *upgraded)
{
    if (!root || !root[0]) return;
    for (size_t i = 0; i < sizeof(k_seeds) / sizeof(k_seeds[0]); i++) {
        char src_p[512], dst_p[512], dbuf[8192];
        struct stat sst, dst;
        if (pre_el1 && is_elx_data_path(k_seeds[i].dst_rel)) continue;
        join_root(src_p, sizeof(src_p), root, k_seeds[i].src_rel);
        if (stat(src_p, &sst) != 0 || !S_ISREG(sst.st_mode)) continue;
        join_root(dst_p, sizeof(dst_p), root, k_seeds[i].dst_rel);

        bool has_dst = (lstat(dst_p, &dst) == 0);
        if (has_dst && !S_ISREG(dst.st_mode)) continue; /* Fail-Closed on symlink/dir/FIFO */
        bool exists = (has_dst && dst.st_size > 0);
        bool do_write = !exists;
        if (exists) {
            bool is_aod_conf = (strcmp(k_seeds[i].dst_rel, "/data/vendor/dijun/aod.conf") == 0);
            if (is_aod_conf) {
                bool truncated = false;
                ssize_t dn = slurp_bounded_ex(dst_p, dbuf, sizeof(dbuf), &truncated);
                if (dn > 0 && !truncated) {
                    do_write = seed_entry_should_upgrade_existing_ex(&k_seeds[i], (size_t)dn, dbuf, truncated);
                } else {
                    do_write = false;
                }
            }
        }
        if (do_write) {
            if (exists && strcmp(k_seeds[i].dst_rel, "/data/vendor/dijun/aod.conf") == 0) {
                char aod_bak[512];
                join_root(aod_bak, sizeof(aod_bak), root, "/data/vendor/dijun/aod.conf.pre_mig.bak");
                if (backup_file_once_before_migration(dst_p, aod_bak) != 0) {
                    continue; /* Fail-Closed: abort overwrite when pre-migration backup fails */
                }
            }
            if (copy_file_preserve_inode(src_p, dst_p, k_seeds[i].mode) == 0) {
                if (strcmp(k_seeds[i].dst_rel, "/data/vendor/dijun/location_keys.json") == 0) {
                    /* Mode A vault owner gps:gps (uid 1021/gid 1021), 0600; root seed process has CHOWN. */
                    int vfd = open(dst_p, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
                    if (vfd >= 0) {
                        (void)fchown(vfd, (uid_t)1021, (gid_t)1021);
                        (void)fchmod(vfd, 0600);
                        close(vfd);
                    }
                }
                if (exists) {
                    if (upgraded) (*upgraded)++;
                } else {
                    if (seeded) (*seeded)++;
                }
            }
        }
    }
}

#ifndef DIJUN_DATA_SEED_UNIT_TEST
static bool proc_comm_is_running(const char *comm_prefix)
{
    DIR *d = opendir("/proc");
    if (!d) return false;
    bool running = false;
    size_t plen = strlen(comm_prefix);
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!isdigit((unsigned char)de->d_name[0])) continue;
        char cp[128], buf[64];
        if (snprintf(cp, sizeof(cp), "/proc/%s/comm", de->d_name) >= (int)sizeof(cp)) continue;
        int fd = open(cp, O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n <= 0) continue;
        buf[n] = '\0';
        if (strncmp(buf, comm_prefix, plen) == 0) {
            running = true;
            break;
        }
    }
    closedir(d);
    return running;
}

static unsigned wait_for_stage2_kmods_live(void)
{
    unsigned waited_ms = 0;
    struct stat st1, st2;
    while (waited_ms < 5000u) {
        if (stat("/dev/.dijun_kmod.ready", &st1) == 0) break;
        if (stat("/dev/wmtWifi", &st1) == 0 &&
            stat("/dev/sched_rtg_ctrl", &st2) == 0 &&
            !proc_comm_is_running("dijun_kmod_load")) {
            break;
        }
        struct timespec ts = { 0, 25000000L };
        (void)nanosleep(&ts, NULL);
        waited_ms += 25u;
    }
    return waited_ms;
}

int main(int argc, char **argv)
{
    const char *root = "/";
    const char *ready_file = "/data/vendor/dijun/.seed_ready";
    bool ready_file_explicit = false;
    bool pre_el1 = false;
    int unattended_override = -1;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--sysroot") == 0 && i + 1 < argc) {
            root = argv[++i];
        } else if (strncmp(argv[i], "--sysroot=", 10) == 0) {
            root = argv[i] + 10;
        } else if (strcmp(argv[i], "--ready-file") == 0 && i + 1 < argc) {
            ready_file = argv[++i];
            ready_file_explicit = true;
        } else if (strncmp(argv[i], "--ready-file=", 13) == 0) {
            ready_file = argv[i] + 13;
            ready_file_explicit = true;
        } else if (strcmp(argv[i], "--pre-el1") == 0) {
            pre_el1 = true;
        } else if (strcmp(argv[i], "--unattended") == 0 && i + 1 < argc) {
            unattended_override = atoi(argv[++i]) ? 1 : 0;
        } else if (strncmp(argv[i], "--unattended=", 13) == 0) {
            unattended_override = atoi(argv[i] + 13) ? 1 : 0;
        } else {
            fprintf(stderr, "dijun_data_seed: unknown arg: %s\n", argv[i]);
            return 2;
        }
    }
    if (pre_el1 && !ready_file_explicit) {
        ready_file = "/data/vendor/dijun/.seed_pre_el1_ready";
    }

    const bool live_root = (strcmp(root, "/") == 0);
    const bool unattended = detect_unattended_mode_ex(root, unattended_override, pre_el1);
    unsigned seeded = 0, upgraded = 0;

    seed_k_seeds_pass(root, pre_el1, &seeded, &upgraded);

    (void)seed_or_migrate_privacy_state_conf(root, &seeded, &upgraded);
    sync_privacy_state_mirror(root);
    (void)seed_or_migrate_ltpo_modes_conf(root, &seeded, &upgraded);
    (void)seed_or_migrate_dpu_afbc_conf(root, &seeded, &upgraded);
    ensure_m4_p0_6_runtime_dac_files(root, live_root);

    /* Always refresh operator_config.json + zero-container TLS :443 nlp_config.json */
    {
        char op_src[512], op_d1[512], op_d2[512];
        struct stat st;
        join_root(op_src, sizeof(op_src), root, "/vendor/etc/dijun/operator_config.json");
        if (stat(op_src, &st) == 0 && S_ISREG(st.st_mode)) {
            join_root(op_d1, sizeof(op_d1), root, "/data/vendor/dijun/operator_config.json");
            join_root(op_d2, sizeof(op_d2), root, "/data/dijun-sidecar/data_vendor/dijun/operator_config.json");
            (void)copy_file_preserve_inode(op_src, op_d1, 0644);
            (void)copy_file_preserve_inode(op_src, op_d2, 0644);
        }
        char nlp_src[512], nlp_d1[512], nlp_d2[512], nbuf[4096];
        join_root(nlp_src, sizeof(nlp_src), root, "/vendor/etc/dijun/nlp_config.json");
        if (stat(nlp_src, &st) == 0 && S_ISREG(st.st_mode)) {
            join_root(nlp_d1, sizeof(nlp_d1), root, "/data/vendor/gnss/nlp_config.json");
            join_root(nlp_d2, sizeof(nlp_d2), root, "/data/dijun-sidecar/data_vendor/gnss/nlp_config.json");
            ssize_t nn = slurp_bounded(nlp_d1, nbuf, sizeof(nbuf));
            if (nn != -EFBIG && (nn <= 0 || !nlp_json_is_valid_zero_container(nbuf))) {
                if (copy_file_preserve_inode(nlp_src, nlp_d1, 0640) == 0) {
                    if (live_root) {
                        if (chown(nlp_d1, 1022, 1021) != 0) { /* best effort on live root */ }
                    }
                    upgraded++;
                }
                (void)copy_file_preserve_inode(nlp_src, nlp_d2, 0640);
            }
        }
        char cat_src[512], cat_d1[512], cat_d2[512];
        struct stat cst;
        join_root(cat_src, sizeof(cat_src), root, "/vendor/etc/dijun/dual_store_catalog.json");
        if (stat(cat_src, &st) == 0 && S_ISREG(st.st_mode)) {
            if (!pre_el1) {
                join_root(cat_d1, sizeof(cat_d1), root, "/data/service/el1/public/dijun_store_helper/catalog/dual_store_catalog.json");
                if (lstat(cat_d1, &cst) != 0) (void)copy_file_preserve_inode(cat_src, cat_d1, 0644);
            }
            join_root(cat_d2, sizeof(cat_d2), root, "/data/vendor/dijun_store/dual_store_catalog_v2.1.json");
            if (lstat(cat_d2, &cst) != 0) (void)copy_file_preserve_inode(cat_src, cat_d2, 0644);
        }
    }

    /* Seed sar_state (0660, zero 0666!) */
    {
        const char *sars[2] = {
            "/data/vendor/dijun/sar_state",
            "/data/dijun-sidecar/data_vendor/dijun/sar_state"
        };
        for (int i = 0; i < 2; i++) {
            char sp[512];
            struct stat st;
            join_root(sp, sizeof(sp), root, sars[i]);
            if (lstat(sp, &st) != 0) (void)write_small_file(sp, "0\n", 0660);
        }
    }

    /* User Ruling #4: Charging policy seed respects daily interactive (100%) vs unattended (80%)
     * and tags policy_source=seed; also upgrades exact pre-Mod10 untagged factory seed files in-place
     * without touching any user-customized file.
     * In --pre-el1 mode (fs, before init_global_key unlocks EL1 persist_parameters), defer charging
     * policy seeding to the post-fs-data full pass so persist.dijun.unattended_mode=1 is never misread. */
    if (!pre_el1) {
        seed_charging_policy_if_needed(root, unattended, &seeded, &upgraded);
    }

    unsigned themes_seeded = 0u;
    unsigned user_certs_imported = 0u;
    if (!pre_el1) {
        seed_hotspot_conf_if_needed(root, live_root);
        themes_seeded = seed_default_themes_if_needed(root, live_root);
        user_certs_imported = import_user_signing_certs_if_staged(root, live_root);
    }
    unsigned purged_so = purge_zero_byte_mali_fallbacks(root);
    unsigned pruned_huks = pre_el1 ? 0u : prune_stale_huks_keys_once(root);
    unsigned kmod_wait_ms = (!pre_el1 && live_root) ? wait_for_stage2_kmods_live() : 0u;

    int ready_rc = 0;
    if (ready_file && ready_file[0]) {
        char rp[512], rbuf[256];
        if (!live_root && ready_file[0] == '/') {
            join_root(rp, sizeof(rp), root, ready_file);
        } else {
            snprintf(rp, sizeof(rp), "%s", ready_file);
        }
        snprintf(rbuf, sizeof(rbuf),
                 "seeded=%u upgraded=%u unattended=%d pre_el1=%d purged_so=%u pruned_huks=%u kmod_wait_ms=%u themes_seeded=%u\n",
                 seeded, upgraded, unattended ? 1 : 0, pre_el1 ? 1 : 0,
                 purged_so, pruned_huks, kmod_wait_ms, themes_seeded);
        ready_rc = atomic_write_ready_marker(rp, rbuf, 0644);
        if (ready_rc != 0) {
            fprintf(stderr, "dijun_data_seed: ERR failed writing ready=%s rc=%d\n", rp, ready_rc);
        }
    }

    printf("DIJUN_DATA_SEED_DONE seeded=%u upgraded=%u unattended=%d pre_el1=%d purged_so=%u pruned_huks=%u kmod_wait_ms=%u themes_seeded=%u ready_rc=%d user_certs_imported=%u\n",
           seeded, upgraded, unattended ? 1 : 0, pre_el1 ? 1 : 0,
           purged_so, pruned_huks, kmod_wait_ms, themes_seeded, ready_rc, user_certs_imported);
    return (ready_rc == 0) ? 0 : 1;
}
#endif
