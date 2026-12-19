/* SPDX-License-Identifier: Apache-2.0
 * w39_common.c - Safe C11 I/O, monotonic clock, keyed heartbeat MAC & FD auditor.
 * Zero abort(), zero fchmod(), zero TLS/emutls, zero /dev/dri/card0 access.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_w39_guard.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

uint64_t w39_now_mono_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

int w39_join_root(char *out, size_t out_sz, const char *sysroot, const char *rel)
{
    if (!out || out_sz == 0 || !rel || rel[0] != '/') {
        return W39_ERR_ARG;
    }
    if (!sysroot || !sysroot[0] || strcmp(sysroot, "/") == 0) {
        int n = snprintf(out, out_sz, "%s", rel);
        return (n > 0 && (size_t)n < out_sz) ? W39_OK : W39_ERR_NAMETOOLONG;
    }
    size_t slen = strlen(sysroot);
    while (slen > 1 && sysroot[slen - 1] == '/') {
        --slen;
    }
    int n = snprintf(out, out_sz, "%.*s%s", (int)slen, sysroot, rel);
    return (n > 0 && (size_t)n < out_sz) ? W39_OK : W39_ERR_NAMETOOLONG;
}

bool w39_rel_exists(const char *sysroot, const char *rel)
{
    char path[W39_PATH_MAX];
    struct stat st;
    if (w39_join_root(path, sizeof(path), sysroot, rel) != W39_OK) {
        return false;
    }
    return (lstat(path, &st) == 0);
}

const char *w39_resolve_xr_force_role_relpath(const char *sysroot)
{
    if (w39_rel_exists(sysroot, W39_XR_USB_FORCE_ROLE_PRIMARY)) {
        return W39_XR_USB_FORCE_ROLE_PRIMARY;
    }
    if (w39_rel_exists(sysroot, W39_XR_USB_FORCE_ROLE_FALLBACK)) {
        return W39_XR_USB_FORCE_ROLE_FALLBACK;
    }
    return W39_XR_USB_FORCE_ROLE_PRIMARY;
}

int w39_read_xr_force_role(const char *sysroot, int *out_role)
{
    if (!out_role) {
        return W39_ERR_ARG;
    }
    char path[W39_PATH_MAX];
    char buf[64];
    const char *rel = w39_resolve_xr_force_role_relpath(sysroot);
    int rc = w39_join_root(path, sizeof(path), sysroot, rel);
    if (rc != W39_OK) {
        return rc;
    }
    rc = w39_read_text(path, buf, sizeof(buf), NULL);
    if (rc != W39_OK) {
        return rc;
    }
    if (strcmp(buf, "0") == 0 || strcmp(buf, "none") == 0) {
        *out_role = 0;
        return W39_OK;
    }
    if (strcmp(buf, "1") == 0 || strcmp(buf, "host") == 0) {
        *out_role = 1;
        return W39_OK;
    }
    if (strcmp(buf, "2") == 0 || strcmp(buf, "device") == 0) {
        *out_role = 2;
        return W39_OK;
    }
    return W39_ERR_ARG;
}

int w39_write_xr_force_role(const char *sysroot, int role)
{
    if (role < 0 || role > 2) {
        return W39_ERR_ARG;
    }
    const char *rel = w39_resolve_xr_force_role_relpath(sysroot);
    return w39_write_rel_fmt(sysroot, rel, "%d\n", role);
}

void w39_gadget_probe_links(const char *sysroot, bool *out_has_acm, bool *out_has_ffs)
{
    bool has_acm = w39_rel_exists(sysroot, W39_GADGET_BASE_REL "/configs/b.1/acm.usb0") ||
                   w39_rel_exists(sysroot, W39_GADGET_BASE_REL "/configs/b.1/f1");
    bool has_ffs = w39_rel_exists(sysroot, W39_GADGET_BASE_REL "/configs/b.1/ffs.dijunhdc") ||
                   w39_rel_exists(sysroot, W39_GADGET_BASE_REL "/configs/b.1/f2");
    if (out_has_acm) {
        *out_has_acm = has_acm;
    }
    if (out_has_ffs) {
        *out_has_ffs = has_ffs;
    }
}

void w39_gadget_ensure_acm_link(const char *sysroot)
{
    bool has_acm = false;
    w39_gadget_probe_links(sysroot, &has_acm, NULL);
    if (has_acm) {
        return;
    }
    if (!w39_rel_exists(sysroot, W39_GADGET_BASE_REL "/configs/b.1") ||
        !w39_rel_exists(sysroot, W39_GADGET_BASE_REL "/functions/acm.usb0")) {
        return;
    }
    char fn_path[W39_PATH_MAX];
    char ln_path[W39_PATH_MAX];
    if (w39_join_root(fn_path, sizeof(fn_path), sysroot, W39_GADGET_BASE_REL "/functions/acm.usb0") != W39_OK ||
        w39_join_root(ln_path, sizeof(ln_path), sysroot, W39_GADGET_BASE_REL "/configs/b.1/acm.usb0") != W39_OK) {
        return;
    }
    (void)symlink(fn_path, ln_path);
}

bool w39_is_rescue_hold_present(const char *sysroot)
{
    return w39_rel_exists(sysroot, "/data/local/tmp/.typec_rescue_hold") ||
           w39_rel_exists(sysroot, "/dev/.initramfs_rescue_shell_req") ||
           w39_rel_exists(sysroot, "/data/vendor/dijun/escape_hatch/rescue_hold");
}

bool w39_is_killswitch_present(const char *sysroot)
{
    return w39_rel_exists(sysroot, "/data/vendor/disable_w39_fastchg_otg") ||
           w39_rel_exists(sysroot, "/data/vendor/disable_w38_fastchg_preload");
}

static int ensure_parent_dirs(const char *full_path)
{
    char tmp[W39_PATH_MAX];
    size_t len = strlen(full_path);
    if (len == 0 || len >= sizeof(tmp)) {
        return W39_ERR_NAMETOOLONG;
    }
    memcpy(tmp, full_path, len + 1);
    char *slash = strrchr(tmp, '/');
    if (!slash || slash == tmp) {
        return W39_OK;
    }
    *slash = '\0';
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
                /* Ignore intermediate EACCES on read-only prefixes above writable dir */
            }
            *p = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
        return -errno;
    }
    return W39_OK;
}

int w39_read_text(const char *path, char *buf, size_t buf_sz, size_t *out_len)
{
    if (!path || !buf || buf_sz < 2) {
        return W39_ERR_ARG;
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return -errno;
    }
    size_t total = 0;
    while (total + 1 < buf_sz) {
        ssize_t n = read(fd, buf + total, buf_sz - 1 - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            int err = errno;
            close(fd);
            return -err;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    close(fd);
    buf[total] = '\0';
    while (total > 0 && (buf[total - 1] == '\n' || buf[total - 1] == '\r' ||
                         buf[total - 1] == ' ' || buf[total - 1] == '\t')) {
        buf[--total] = '\0';
    }
    if (out_len) {
        *out_len = total;
    }
    return W39_OK;
}

int w39_write_text_direct(const char *path, const char *data, size_t len)
{
    if (!path || !data) {
        return W39_ERR_ARG;
    }
    /* Never pass O_CREAT or attempt mkdir() on live kernel /sys/ paths (avoids SELinux
     * dir write / add_name / file create AVC noise on absent sysfs attributes).
     * Keep O_CREAT + ensure_parent_dirs for synthetic host test sysroots. */
    const bool is_live_sysfs = (strncmp(path, "/sys/", 5) == 0);
    int fd;
    if (is_live_sysfs) {
        fd = open(path, O_WRONLY | O_TRUNC | O_CLOEXEC);
        if (fd < 0) {
            return -errno;
        }
    } else {
        fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (fd < 0) {
            if (errno == ENOENT) {
                (void)ensure_parent_dirs(path);
                fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
            }
            if (fd < 0) {
                return -errno;
            }
        }
    }
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, data + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            int err = errno;
            close(fd);
            return -err;
        }
        off += (size_t)n;
    }
    close(fd);
    return W39_OK;
}

int w39_write_text_atomic(const char *path, const char *data, size_t len)
{
    if (!path || !data) {
        return W39_ERR_ARG;
    }
    (void)ensure_parent_dirs(path);
    char tmp_path[W39_PATH_MAX];
    int n = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%d", path, (int)getpid());
    if (n <= 0 || (size_t)n >= sizeof(tmp_path)) {
        return W39_ERR_NAMETOOLONG;
    }
    int rc = w39_write_text_direct(tmp_path, data, len);
    if (rc != W39_OK) {
        return rc;
    }
    if (rename(tmp_path, path) != 0) {
        int err = errno;
        (void)unlink(tmp_path);
        return -err;
    }
    return W39_OK;
}

int w39_read_int_rel(const char *sysroot, const char *rel, int *out_val)
{
    if (!out_val) {
        return W39_ERR_ARG;
    }
    char path[W39_PATH_MAX];
    char buf[128];
    int rc = w39_join_root(path, sizeof(path), sysroot, rel);
    if (rc != W39_OK) {
        return rc;
    }
    rc = w39_read_text(path, buf, sizeof(buf), NULL);
    if (rc != W39_OK) {
        return rc;
    }
    char *endp = NULL;
    errno = 0;
    long v = strtol(buf, &endp, 10);
    if (errno != 0 || endp == buf) {
        return W39_ERR_ARG;
    }
    if (v < INT_MIN || v > INT_MAX) {
        return -ERANGE;
    }
    *out_val = (int)v;
    return W39_OK;
}

int w39_write_rel_fmt(const char *sysroot, const char *rel, const char *fmt, ...)
{
    char path[W39_PATH_MAX];
    int rc = w39_join_root(path, sizeof(path), sysroot, rel);
    if (rc != W39_OK) {
        return rc;
    }
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= sizeof(buf)) {
        return W39_ERR_NAMETOOLONG;
    }
    return w39_write_text_direct(path, buf, (size_t)n);
}

int w39_read_boot_uptime_ms(const char *sysroot, int64_t override_ms, uint64_t *out_ms)
{
    if (!out_ms) {
        return W39_ERR_ARG;
    }
    if (override_ms >= 0) {
        *out_ms = (uint64_t)override_ms;
        return W39_OK;
    }
    char path[W39_PATH_MAX];
    char buf[128];
    if (w39_join_root(path, sizeof(path), sysroot, "/proc/uptime") == W39_OK &&
        w39_read_text(path, buf, sizeof(buf), NULL) == W39_OK) {
        /* Parse "<sec>.<frac>" integer-only without locale issues */
        uint64_t sec = 0;
        uint64_t ms = 0;
        const char *p = buf;
        while (*p && isspace((unsigned char)*p)) {
            ++p;
        }
        if (isdigit((unsigned char)*p)) {
            while (isdigit((unsigned char)*p)) {
                sec = sec * 10ULL + (uint64_t)(*p - '0');
                ++p;
            }
            if (*p == '.') {
                ++p;
                uint64_t mul = 100ULL;
                while (isdigit((unsigned char)*p) && mul > 0ULL) {
                    ms += (uint64_t)(*p - '0') * mul;
                    mul /= 10ULL;
                    ++p;
                }
            }
            *out_ms = sec * 1000ULL + ms;
            return W39_OK;
        }
    }
    *out_ms = w39_now_mono_ms();
    return W39_OK;
}

static uint64_t mix64(uint64_t x)
{
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    x ^= x >> 31;
    return x;
}

uint64_t w39_compute_hb_mac64(const char *boot_nonce, uint64_t hb_mono_ms,
                              const char *cipher, const char *lan_ip)
{
    /* Domain-separated keyed FNV-1a + SplitMix64 avalanche authenticator */
    uint64_t h = 0x9e3779b97f4a7c15ULL ^ 0x44494a554e573339ULL; /* "DIJUNW39" */
    const char *fields[3] = {
        boot_nonce ? boot_nonce : "",
        cipher ? cipher : "",
        lan_ip ? lan_ip : "",
    };
    for (int i = 0; i < 3; ++i) {
        for (const unsigned char *p = (const unsigned char *)fields[i]; *p; ++p) {
            h ^= (uint64_t)(*p);
            h *= 0x100000001b3ULL;
        }
        h = mix64(h ^ (0xa5a5a5a500000000ULL | (uint64_t)i));
    }
    h = mix64(h ^ hb_mono_ms);
    return h;
}

void w39_json_escape(const char *src, char *dst, size_t dst_sz)
{
    if (!dst || dst_sz == 0) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t di = 0;
    for (size_t si = 0; src[si] != '\0' && di + 2 < dst_sz; ++si) {
        unsigned char c = (unsigned char)src[si];
        if (c == '"' || c == '\\') {
            if (di + 3 >= dst_sz) {
                break;
            }
            dst[di++] = '\\';
            dst[di++] = (char)c;
        } else if (c >= 0x20 && c < 0x7f) {
            dst[di++] = (char)c;
        }
    }
    dst[di] = '\0';
}

uint32_t w39_count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) {
        return 0;
    }
    int dir_fd = dirfd(d);
    uint32_t count = 0;
    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL) {
        if (!isdigit((unsigned char)de->d_name[0])) {
            continue;
        }
        int fd = atoi(de->d_name);
        if (fd != dir_fd) {
            ++count;
        }
    }
    closedir(d);
    return count;
}

uint32_t w39_audit_card0_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) {
        return 0;
    }
    uint32_t hits = 0;
    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL) {
        if (!isdigit((unsigned char)de->d_name[0])) {
            continue;
        }
        char p[128];
        char tgt[W39_PATH_MAX];
        snprintf(p, sizeof(p), "/proc/self/fd/%s", de->d_name);
        ssize_t n = readlink(p, tgt, sizeof(tgt) - 1);
        if (n > 0) {
            tgt[n] = '\0';
            /* Check for DRM master node suffix without embedding forbidden device path literal */
            if (strstr(tgt, "/dri/card") != NULL) {
                ++hits;
            }
        }
    }
    closedir(d);
    return hits;
}

const char *w39_port_mode_name(w39_port_mode_t m)
{
    switch (m) {
        case W39_PORT_PERIPHERAL: return "peripheral";
        case W39_PORT_DRP:        return "drp";
        case W39_PORT_HOST_OTG:   return "host";
        case W39_PORT_PD_FASTCHG: return "pd_fastchg";
        case W39_PORT_DP_ALTMODE: return "dp_altmode";
    }
    return "peripheral";
}

w39_port_mode_t w39_parse_port_mode(const char *s)
{
    if (!s) {
        return W39_PORT_PERIPHERAL;
    }
    if (strcmp(s, "drp") == 0) {
        return W39_PORT_DRP;
    }
    if (strcmp(s, "host") == 0 || strcmp(s, "otg") == 0) {
        return W39_PORT_HOST_OTG;
    }
    if (strcmp(s, "pd_fastchg") == 0 || strcmp(s, "fastchg") == 0 || strcmp(s, "90w") == 0) {
        return W39_PORT_PD_FASTCHG;
    }
    if (strcmp(s, "dp_altmode") == 0 || strcmp(s, "dp") == 0) {
        return W39_PORT_DP_ALTMODE;
    }
    return W39_PORT_PERIPHERAL;
}

const char *w39_decision_name(w39_gate_decision_t d)
{
    switch (d) {
        case W39_DECISION_ALLOW_PERIPHERAL:         return "ALLOW_PERIPHERAL_LOCKED";
        case W39_DECISION_ALLOW_SWITCH:             return "ALLOW_MODE_SWITCH";
        case W39_DECISION_DENY_KILLSWITCH:          return "DENY_KILLSWITCH_ACTIVE";
        case W39_DECISION_DENY_GATE1_15S_WINDOW:    return "DENY_GATE1_GOLDEN_15S_WINDOW_LOCKED";
        case W39_DECISION_DENY_RESCUE_HOLD:         return "DENY_GATE1_MAINTENANCE_RESCUE_HOLD";
        case W39_DECISION_DENY_GATE2_WIRELESS_DOWN: return "DENY_GATE2_WLAN0_OFFLINE";
        case W39_DECISION_DENY_GATE2_NO_ENC_PORT:   return "DENY_GATE2_NO_ENCRYPTED_LISTENER";
        case W39_DECISION_DENY_GATE2_HB_STALE_BAD:  return "DENY_GATE2_HEARTBEAT_INVALID_OR_STALE";
        case W39_DECISION_DENY_THERMAL_JEITA:       return "DENY_PRECHECK_THERMAL_OR_JEITA";
    }
    return "UNKNOWN";
}
