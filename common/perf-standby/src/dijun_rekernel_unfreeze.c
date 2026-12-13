/* SPDX-License-Identifier: Apache-2.0
 * dijun_rekernel_unfreeze.c - Unified Single-Consumer Re-Kernel 16GB
 * Freeze-Keepalive Unfreeze Dispatcher.
 *
 * Strictly zero chmod/fchmod/abort/__assert_fail/__emutls/system/popen/fork/exec/AF_INET.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_rekernel_unfreeze.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <time.h>
#include <unistd.h>
#ifdef __OHOS__
#define _UAPI_LINUX_SOCKET_H
typedef unsigned short __kernel_sa_family_t;
#endif
#include <linux/netlink.h>

#ifndef CGROUP_SUPER_MAGIC
#define CGROUP_SUPER_MAGIC  0x0027e0ebUL
#endif
#ifndef CGROUP2_SUPER_MAGIC
#define CGROUP2_SUPER_MAGIC 0x63677270UL
#endif

/* Exact ABI mirror of src/xiaomi-dijun-kernel/kmod/dijun_rekernel_hmos.h */
#define RK_UAPI_MAGIC    0x72U
#define RK_UAPI_MIN_UNIT 22
#define RK_UAPI_MAX_UNIT 31

struct rk_uapi_stats {
    uint64_t events_emitted;
    uint64_t sync_wakeups;
    uint64_t async_wakeups;
    uint64_t dedup_suppressed;
    uint64_t ring_overflows;
    uint64_t netlink_sent;
    uint64_t dev_read_count;
    uint32_t ring_pending;
    int      netlink_unit;
    uint32_t enabled;
    uint32_t report_async;
    uint32_t cooldown_ms;
};

#define RK_IOC_GET_STATS _IOR(RK_UAPI_MAGIC, 1, struct rk_uapi_stats)

static uint64_t rk_mono_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ULL;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

void dijun_rk_unfreeze_cfg_defaults(dijun_rk_unfreeze_cfg_t *cfg) {
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    snprintf(cfg->dev_path, sizeof(cfg->dev_path), "/dev/dijun_rekernel_hmos");
    snprintf(cfg->proc_root, sizeof(cfg->proc_root), "/proc");
    snprintf(cfg->sysroot, sizeof(cfg->sysroot), "/");
    snprintf(cfg->cgroup_roots[0], sizeof(cfg->cgroup_roots[0]), "/dev/frz");
    snprintf(cfg->cgroup_roots[1], sizeof(cfg->cgroup_roots[1]), "/sys/fs/cgroup/unified");
    snprintf(cfg->cgroup_roots[2], sizeof(cfg->cgroup_roots[2]), "/sys/fs/cgroup");
    snprintf(cfg->cgroup_roots[3], sizeof(cfg->cgroup_roots[3]), "/sys/fs/cgroup/freezer");
    cfg->cgroup_root_count = 4U;
    cfg->strict_cgroup_magic = 1;
    cfg->thaw_async_oneway = 0;
    cfg->anco_lease_ms = 5000U;
    cfg->backoff_init_ms = 10U;
    cfg->backoff_max_ms = 1000U;
}

static int parse_field_i32(const char *line, const char *key, int32_t *out_val) {
    size_t klen = strlen(key);
    const char *p = line;
    while ((p = strstr(p, key)) != NULL) {
        if ((p == line || p[-1] == ',' || p[-1] == ';' || p[-1] == ' ') && p[klen] == '=') {
            const char *vp = p + klen + 1U;
            if (!(*vp == '-' ? isdigit((unsigned char)vp[1]) : isdigit((unsigned char)*vp))) {
                return -EINVAL;
            }
            char *endp = NULL;
            errno = 0;
            long v = strtol(vp, &endp, 10);
            if (errno == 0 && endp != vp && v >= -2147483647L - 1L && v <= 2147483647L &&
                (*endp == ',' || *endp == ';' || *endp == '\n' || *endp == '\r' || *endp == '\0')) {
                *out_val = (int32_t)v;
                return 0;
            }
            return -EINVAL;
        }
        p += klen;
    }
    return -ENOENT;
}

static int parse_field_u32(const char *line, const char *key, uint32_t *out_val) {
    size_t klen = strlen(key);
    const char *p = line;
    while ((p = strstr(p, key)) != NULL) {
        if ((p == line || p[-1] == ',' || p[-1] == ';' || p[-1] == ' ') && p[klen] == '=') {
            const char *vp = p + klen + 1U;
            if (!isdigit((unsigned char)*vp)) return -EINVAL;
            char *endp = NULL;
            errno = 0;
            unsigned long v = strtoul(vp, &endp, 10);
            if (errno == 0 && endp != vp && v <= 4294967295UL &&
                (*endp == ',' || *endp == ';' || *endp == '\n' || *endp == '\r' || *endp == '\0')) {
                *out_val = (uint32_t)v;
                return 0;
            }
            return -EINVAL;
        }
        p += klen;
    }
    return -ENOENT;
}

int dijun_rk_parse_event_line(const char *line, dijun_rk_parsed_ev_t *out_ev) {
    if (!line || !line[0] || !out_ev) return -EINVAL;
    memset(out_ev, 0, sizeof(*out_ev));

    if (strncmp(line, "type=Binder,", 12U) == 0 || strstr(line, ",type=Binder,") != NULL) {
        out_ev->ev_type = DIJUN_RK_EV_BINDER;
    } else if (strncmp(line, "type=Signal,", 12U) == 0 || strstr(line, ",type=Signal,") != NULL) {
        out_ev->ev_type = DIJUN_RK_EV_SIGNAL;
    } else {
        return -EBADMSG;
    }

    int32_t tpid = 0;
    if (parse_field_i32(line, "target_pid", &tpid) != 0) {
        if (parse_field_i32(line, "dst_pid", &tpid) != 0) {
            return -EBADMSG;
        }
    }
    if (tpid <= 1) return -EINVAL;
    out_ev->target_pid = tpid;

    int32_t fpid = 0;
    if (parse_field_i32(line, "from_pid", &fpid) == 0 && fpid > 0) {
        out_ev->caller_pid = fpid;
    }
    uint32_t fuid = 0U, tuid = 0U, oneway = 0U;
    if (parse_field_u32(line, "from", &fuid) == 0) out_ev->caller_uid = fuid;
    if (parse_field_u32(line, "target", &tuid) == 0) out_ev->target_uid = tuid;
    if (parse_field_u32(line, "oneway", &oneway) == 0) out_ev->oneway = oneway ? 1U : 0U;

    return 0;
}

int dijun_rk_query_nl_unit(int dev_fd) {
    if (dev_fd < 0) return -EINVAL;
    struct rk_uapi_stats st;
    memset(&st, 0, sizeof(st));
    if (ioctl(dev_fd, RK_IOC_GET_STATS, &st) != 0) {
        return -errno;
    }
    if (st.netlink_unit < RK_UAPI_MIN_UNIT || st.netlink_unit > RK_UAPI_MAX_UNIT) {
        return -ENODEV;
    }
    return st.netlink_unit;
}

int dijun_rk_open_and_register_nl(int dev_fd, int *out_unit) {
    if (out_unit) *out_unit = -1;
    int unit = dijun_rk_query_nl_unit(dev_fd);
    if (unit < 0) return unit;

    int s = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, unit);
    if (s < 0) return -errno;

    struct sockaddr_nl local;
    memset(&local, 0, sizeof(local));
    local.nl_family = AF_NETLINK;
    local.nl_pid = (uint32_t)getpid();
    local.nl_groups = 0U;
    if (bind(s, (const struct sockaddr *)&local, (socklen_t)sizeof(local)) != 0) {
        int e = -errno;
        close(s);
        return e;
    }

    /* Send explicit unicast registration message to kernel pid=0 so dijun_rekernel_nl_recv
     * records our portid (never rely on blind multicast bind). */
    struct {
        struct nlmsghdr hdr;
        char payload[16];
    } reg;
    memset(&reg, 0, sizeof(reg));
    reg.hdr.nlmsg_len = NLMSG_LENGTH(8U);
    reg.hdr.nlmsg_type = NLMSG_NOOP;
    reg.hdr.nlmsg_flags = NLM_F_REQUEST;
    reg.hdr.nlmsg_seq = 1U;
    reg.hdr.nlmsg_pid = (uint32_t)getpid();
    memcpy(reg.payload, "REGISTER", 8U);

    struct sockaddr_nl dst;
    memset(&dst, 0, sizeof(dst));
    dst.nl_family = AF_NETLINK;
    dst.nl_pid = 0U;
    dst.nl_groups = 0U;

    ssize_t w = sendto(s, &reg, reg.hdr.nlmsg_len, MSG_NOSIGNAL,
                       (const struct sockaddr *)&dst, (socklen_t)sizeof(dst));
    if (w < 0) {
        int e = -errno;
        close(s);
        return e;
    }
    if (out_unit) *out_unit = unit;
    return s;
}

/* Read /proc/<pid>/cgroup via pinned O_NOFOLLOW dirfd and extract v2/v1 freezer relpath. */
static int read_pid_cgroup_paths(const char *proc_root, int32_t target_pid,
                                 char *v2_rel, size_t v2_cap,
                                 char *v1_rel, size_t v1_cap,
                                 dijun_rk_stats_t *stats) {
    v2_rel[0] = '\0';
    v1_rel[0] = '\0';

    int prfd = open(proc_root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (prfd < 0) return -errno;

    char pid_s[32];
    snprintf(pid_s, sizeof(pid_s), "%d", (int)target_pid);
    int pdfd = openat(prfd, pid_s, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    close(prfd);
    if (pdfd < 0) {
        if (errno == ELOOP && stats) stats->symlink_rejected++;
        return -errno;
    }

    int cgfd = openat(pdfd, "cgroup", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    close(pdfd);
    if (cgfd < 0) {
        if (errno == ELOOP && stats) stats->symlink_rejected++;
        return -errno;
    }

    char buf[2048];
    size_t got = 0U;
    while (got + 1U < sizeof(buf)) {
        ssize_t r = read(cgfd, buf + got, sizeof(buf) - 1U - got);
        if (r > 0) got += (size_t)r;
        else if (r == 0) break;
        else if (errno == EINTR) continue;
        else { int e = -errno; close(cgfd); return e; }
    }
    close(cgfd);
    buf[got] = '\0';

    const char *p = buf;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        if (llen > 4U) {
            const char *c1 = (const char *)memchr(p, ':', llen);
            const char *c2 = c1 ? (const char *)memchr(c1 + 1, ':', (size_t)((p + llen) - (c1 + 1))) : NULL;
            if (c1 && c2) {
                size_t ctrl_len = (size_t)(c2 - (c1 + 1));
                const char *rpath = c2 + 1;
                size_t rlen = (size_t)((p + llen) - rpath);
                while (rlen > 0U && (rpath[rlen - 1U] == '\r' || rpath[rlen - 1U] == ' ')) rlen--;
                if (rlen > 0U && rpath[0] == '/') {
                    if (ctrl_len == 0U && (size_t)(c1 - p) == 1U && p[0] == '0') {
                        if (rlen < v2_cap) {
                            memcpy(v2_rel, rpath, rlen);
                            v2_rel[rlen] = '\0';
                        }
                    } else if (ctrl_len >= 7U) {
                        const char *ctrl_s = c1 + 1;
                        const char *ctrl_e = c2;
                        const char *tok = ctrl_s;
                        int is_freezer_ctrl = 0;
                        while (tok < ctrl_e) {
                            const char *comma = (const char *)memchr(tok, ',', (size_t)(ctrl_e - tok));
                            const char *te = comma ? comma : ctrl_e;
                            if ((size_t)(te - tok) == 7U && memcmp(tok, "freezer", 7U) == 0) {
                                is_freezer_ctrl = 1;
                                break;
                            }
                            if (!comma) break;
                            tok = comma + 1;
                        }
                        if (is_freezer_ctrl && rlen < v1_cap) {
                            memcpy(v1_rel, rpath, rlen);
                            v1_rel[rlen] = '\0';
                        }
                    }
                }
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    return (v2_rel[0] || v1_rel[0]) ? 0 : -ENOENT;
}

static int validate_cgroup_relpath(const char *rel) {
    if (!rel || rel[0] != '/' || rel[1] == '\0') return -EINVAL; /* Reject empty or root '/' */
    if (strlen(rel) >= 220U) return -ENAMETOOLONG;
    if (strstr(rel, "..") != NULL || strstr(rel, "//") != NULL) return -EACCES;
    for (size_t i = 0U; rel[i] != '\0'; ++i) {
        unsigned char c = (unsigned char)rel[i];
        if (c == '/') continue;
        if (!(isalnum(c) || c == '_' || c == '-' || c == '.' || c == '@' || c == ':')) {
            return -EINVAL;
        }
    }
    return 0;
}

static int verify_cgroup_root_fd(int rfd, int strict_magic, int *out_is_v2) {
    if (out_is_v2) *out_is_v2 = 0;
    struct statfs sfs;
    if (fstatfs(rfd, &sfs) != 0) return -errno;
    unsigned long ftype = (unsigned long)sfs.f_type;
    if (ftype == CGROUP2_SUPER_MAGIC) {
        if (out_is_v2) *out_is_v2 = 1;
        return 0;
    }
    if (ftype == CGROUP_SUPER_MAGIC) {
        if (out_is_v2) *out_is_v2 = 0;
        return 0;
    }
    if (strict_magic) {
        return -EXDEV; /* Non-cgroup filesystem strictly blocked on real device! */
    }
    /* Host unit-test mode: still require non-symlink cgroup sentinel file under root */
    struct stat st;
    if (fstatat(rfd, "cgroup.controllers", &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(st.st_mode)) {
        if (out_is_v2) *out_is_v2 = 1;
        return 0;
    }
    if (fstatat(rfd, "cgroup.procs", &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(st.st_mode)) {
        if (out_is_v2) *out_is_v2 = 0;
        return 0;
    }
    return -EXDEV;
}

/* Open <root>/<rel> walking component-by-component with O_NOFOLLOW (zero symlink escape). */
static int open_cgroup_dir_nosymlink(const char *root_path, const char *rel_path,
                                     int strict_magic, int *out_is_v2,
                                     dijun_rk_stats_t *stats) {
    if (validate_cgroup_relpath(rel_path) != 0) return -EINVAL;

    int cur_fd = open(root_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (cur_fd < 0) {
        int e = errno;
        if (e == ENOTDIR || e == ELOOP) {
            struct stat lst;
            if (lstat(root_path, &lst) == 0 && S_ISLNK(lst.st_mode)) e = ELOOP;
        }
        if (e == ELOOP && stats) stats->symlink_rejected++;
        return -e;
    }

    int mrc = verify_cgroup_root_fd(cur_fd, strict_magic, out_is_v2);
    if (mrc != 0) {
        close(cur_fd);
        if (mrc == -EXDEV && stats) stats->non_cgroup_rejected++;
        return mrc;
    }

    const char *p = rel_path + 1; /* skip leading '/' */
    while (*p) {
        const char *sl = strchr(p, '/');
        size_t clen = sl ? (size_t)(sl - p) : strlen(p);
        if (clen == 0U || clen >= 128U) {
            close(cur_fd);
            return -EINVAL;
        }
        char comp[128];
        memcpy(comp, p, clen);
        comp[clen] = '\0';
        if (strcmp(comp, ".") == 0 || strcmp(comp, "..") == 0) {
            close(cur_fd);
            return -EACCES;
        }

        int next_fd = openat(cur_fd, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        int e = errno;
        if (next_fd < 0) {
            if (e == ENOTDIR || e == ELOOP) {
                struct stat lst;
                if (fstatat(cur_fd, comp, &lst, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(lst.st_mode)) {
                    e = ELOOP;
                }
            }
            close(cur_fd);
            if (e == ELOOP && stats) stats->symlink_rejected++;
            return -e;
        }
        close(cur_fd);
        cur_fd = next_fd;
        if (!sl) break;
        p = sl + 1;
    }
    return cur_fd;
}

static int parse_strict_pid_token(const char *tok, int32_t *out_pid) {
    if (!tok || !tok[0]) return -1;
    for (size_t i = 0U; tok[i] != '\0'; ++i) {
        if (!isdigit((unsigned char)tok[i])) return -1;
    }
    errno = 0;
    char *endp = NULL;
    long v = strtol(tok, &endp, 10);
    if (errno != 0 || endp == tok || *endp != '\0' || v <= 0L || v > 4194304L) return -1;
    *out_pid = (int32_t)v;
    return 0;
}

static int cgroup_procs_contains_pid(int cg_dfd, int32_t target_pid, dijun_rk_stats_t *stats) {
    int fd = openat(cg_dfd, "cgroup.procs", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ELOOP && stats) stats->symlink_rejected++;
        return 0;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return 0;
    }
    char buf[8192];
    int found = 0;
    char rem[32] = "";
    size_t rem_len = 0U;
    for (;;) {
        ssize_t r = read(fd, buf, sizeof(buf) - 1U);
        if (r < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (r == 0) {
            if (rem_len > 0U) {
                rem[rem_len] = '\0';
                int32_t pid_v = 0;
                if (parse_strict_pid_token(rem, &pid_v) == 0 && pid_v == target_pid) found = 1;
            }
            break;
        }
        for (ssize_t i = 0; i < r; ++i) {
            if (buf[i] == '\n' || buf[i] == '\r' || buf[i] == ' ') {
                if (rem_len > 0U) {
                    rem[rem_len] = '\0';
                    int32_t pid_v = 0;
                    if (parse_strict_pid_token(rem, &pid_v) == 0 && pid_v == target_pid) {
                        found = 1;
                        break;
                    }
                    rem_len = 0U;
                }
            } else if (rem_len + 1U < sizeof(rem)) {
                rem[rem_len++] = buf[i];
            }
        }
        if (found) break;
    }
    close(fd);
    return found;
}

static void refresh_anco_thaw_lease(const dijun_rk_unfreeze_cfg_t *cfg) {
    if (!cfg || cfg->anco_lease_ms == 0U) return;
    char dir_p[320];
    if (strcmp(cfg->sysroot, "/") == 0) {
        snprintf(dir_p, sizeof(dir_p), "/data/virt_service");
    } else {
        snprintf(dir_p, sizeof(dir_p), "%s/data/virt_service", cfg->sysroot);
    }
    int dfd = open(dir_p, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) return;

    /* Exact filename match with w45_anco_gms.h:W46_THAW_LEASE_FILE ("/data/virt_service/anco_thaw_until_ms.state") */
    char tmp_n[64];
    snprintf(tmp_n, sizeof(tmp_n), ".anco_thaw_until_ms.tmp.%ld", (long)getpid());
    (void)unlinkat(dfd, tmp_n, 0);
    int fd = openat(dfd, tmp_n, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd >= 0) {
        char lbuf[64];
        uint64_t deadline = rk_mono_ms() + (uint64_t)cfg->anco_lease_ms;
        int n = snprintf(lbuf, sizeof(lbuf), "%llu\n", (unsigned long long)deadline);
        if (n > 0 && write(fd, lbuf, (size_t)n) == (ssize_t)n) {
            close(fd);
            (void)renameat(dfd, tmp_n, dfd, "anco_thaw_until_ms.state");
        } else {
            close(fd);
            (void)unlinkat(dfd, tmp_n, 0);
        }
    }
    close(dfd);
}

static int cgroup_v2_events_is_frozen(int cg_dfd, dijun_rk_stats_t *stats) {
    int fd = openat(cg_dfd, "cgroup.events", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ELOOP && stats) stats->symlink_rejected++;
        return 0;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return 0;
    }
    char buf[256];
    memset(buf, 0, sizeof(buf));
    ssize_t r = read(fd, buf, sizeof(buf) - 1U);
    close(fd);
    if (r <= 0) return 0;
    const char *p = buf;
    while (*p) {
        if (strncmp(p, "frozen 1", 8U) == 0 &&
            (p[8] == '\n' || p[8] == '\r' || p[8] == '\0')) {
            return 1;
        }
        const char *nl = strchr(p, '\n');
        if (!nl) break;
        p = nl + 1;
    }
    return 0;
}

static int thaw_cgroup_dirfd(int cg_dfd, int is_v2_hint,
                             dijun_rk_stats_t *stats,
                             int *out_was_frozen,
                             int *out_need_ancestor_check) {
    *out_was_frozen = 0;
    if (out_need_ancestor_check) *out_need_ancestor_check = 0;

    /* Try cgroup.freeze first (cgroup v2 & OHOS /dev/frz v2), then freezer.state (v1) */
    const char *try_names[2];
    int try_is_v2[2];
    if (is_v2_hint) {
        try_names[0] = "cgroup.freeze"; try_is_v2[0] = 1;
        try_names[1] = "freezer.state"; try_is_v2[1] = 0;
    } else {
        try_names[0] = "freezer.state"; try_is_v2[0] = 0;
        try_names[1] = "cgroup.freeze"; try_is_v2[1] = 1;
    }

    for (int i = 0; i < 2; ++i) {
        int fd = openat(cg_dfd, try_names[i], O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0) {
            if (errno == ELOOP && stats) {
                stats->symlink_rejected++;
                return -ELOOP;
            }
            continue;
        }
        struct stat st;
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
            close(fd);
            return -EACCES;
        }
        char cur[32];
        memset(cur, 0, sizeof(cur));
        ssize_t r = read(fd, cur, sizeof(cur) - 1U);
        if (r <= 0) {
            close(fd);
            return -EIO;
        }
        int frozen_now = 0;
        if (try_is_v2[i]) {
            frozen_now = (cur[0] == '1') ? 1 : 0;
        } else {
            frozen_now = (strncmp(cur, "FROZEN", 6U) == 0 || strncmp(cur, "FREEZING", 8U) == 0) ? 1 : 0;
        }
        if (!frozen_now) {
            close(fd);
            if (try_is_v2[i] && out_need_ancestor_check &&
                cgroup_v2_events_is_frozen(cg_dfd, stats)) {
                *out_need_ancestor_check = 1;
            }
            *out_was_frozen = 0;
            return 0;
        }
        if (lseek(fd, 0, SEEK_SET) < 0) {
            int e = -errno;
            close(fd);
            return e;
        }
        const char *val = try_is_v2[i] ? "0\n" : "THAWED\n";
        size_t vlen = strlen(val);
        ssize_t w = write(fd, val, vlen);
        int werr = errno;
        close(fd);
        if (w != (ssize_t)vlen) return werr ? -werr : -EIO;
        *out_was_frozen = 1;
        return 0;
    }
    return -ENOENT;
}

/* Walk non-root ancestors of a cgroup v2 leaf whose cgroup.events reports "frozen 1"
 * (e.g. /anco_hmos/uid_10100/pid_4242 frozen by parent /anco_hmos/cgroup.freeze=1). */
static int thaw_v2_frozen_ancestor(const char *root_path, const char *leaf_rel,
                                   int strict_magic, dijun_rk_stats_t *stats,
                                   char *thawed_rel_out, size_t thawed_rel_cap) {
    char anc[256];
    snprintf(anc, sizeof(anc), "%s", leaf_rel);
    for (;;) {
        char *last_sl = strrchr(anc, '/');
        if (!last_sl || last_sl == anc) {
            break; /* Never touch cgroup root '/'! */
        }
        *last_sl = '\0';
        int is_v2 = 0;
        int adfd = open_cgroup_dir_nosymlink(root_path, anc, strict_magic, &is_v2, stats);
        if (adfd < 0) {
            if (adfd == -ELOOP || adfd == -EXDEV) return adfd;
            continue;
        }
        int was_frozen = 0;
        int trc = thaw_cgroup_dirfd(adfd, 1, stats, &was_frozen, NULL);
        close(adfd);
        if (trc == 0 && was_frozen) {
            if (thawed_rel_out && thawed_rel_cap > 0U) {
                snprintf(thawed_rel_out, thawed_rel_cap, "%s", anc);
            }
            return 1;
        }
    }
    return 0;
}

int dijun_rk_dispatch_event(const dijun_rk_unfreeze_cfg_t *cfg,
                            const dijun_rk_parsed_ev_t *ev,
                            dijun_rk_stats_t *stats,
                            dijun_rk_thaw_outcome_t *out_outcome) {
    if (out_outcome) *out_outcome = DIJUN_RK_THAW_SKIPPED_NOT_FROZEN;
    if (!cfg || !ev || ev->target_pid <= 1) return -EINVAL;

    if (ev->oneway && !cfg->thaw_async_oneway) {
        if (stats) stats->events_ignored_async++;
        return 0;
    }

    char v2_rel[256] = "";
    char v1_rel[256] = "";
    int prc = read_pid_cgroup_paths(cfg->proc_root, ev->target_pid,
                                    v2_rel, sizeof(v2_rel),
                                    v1_rel, sizeof(v1_rel), stats);
    if (prc != 0) return prc;

    const char *rels[2] = { v2_rel, v1_rel };
    int last_err = -ENOENT;
    int saw_non_frozen = 0;

    for (uint32_t r = 0U; r < cfg->cgroup_root_count && r < DIJUN_RK_UNFREEZE_MAX_ROOTS; ++r) {
        if (!cfg->cgroup_roots[r][0]) continue;
        for (int k = 0; k < 2; ++k) {
            if (!rels[k][0]) continue;
            int is_v2 = 0;
            int cg_dfd = open_cgroup_dir_nosymlink(cfg->cgroup_roots[r], rels[k],
                                                   cfg->strict_cgroup_magic, &is_v2, stats);
            if (cg_dfd < 0) {
                if (cg_dfd == -ELOOP || cg_dfd == -EXDEV) last_err = cg_dfd;
                continue;
            }
            if (!cgroup_procs_contains_pid(cg_dfd, ev->target_pid, stats)) {
                close(cg_dfd);
                if (stats) stats->skipped_pid_mismatch++;
                continue;
            }
            int was_frozen = 0;
            int need_anc = 0;
            int trc = thaw_cgroup_dirfd(cg_dfd, is_v2, stats, &was_frozen, &need_anc);
            close(cg_dfd);
            if (trc != 0) {
                last_err = trc;
                continue;
            }

            char thawed_rel[256] = "";
            if (!was_frozen && need_anc) {
                int arc = thaw_v2_frozen_ancestor(cfg->cgroup_roots[r], rels[k],
                                                  cfg->strict_cgroup_magic, stats,
                                                  thawed_rel, sizeof(thawed_rel));
                if (arc > 0) {
                    was_frozen = 1;
                } else if (arc < 0) {
                    last_err = arc;
                    continue;
                }
            }
            if (!was_frozen) {
                /* Do NOT early-return in hybrid cgroup v2+v1 setups: another root/hierarchy
                 * (e.g. v1 /dev/frz or /sys/fs/cgroup/freezer) may still hold target frozen! */
                saw_non_frozen = 1;
                continue;
            }

            const char *chk_rel = thawed_rel[0] ? thawed_rel : rels[k];
            int is_anco = (strstr(rels[k], "anco_hmos") != NULL ||
                           strstr(rels[k], "/anco") != NULL ||
                           strstr(chk_rel, "anco_hmos") != NULL ||
                           strstr(chk_rel, "/anco") != NULL);
            if (is_anco) {
                refresh_anco_thaw_lease(cfg);
                if (stats) stats->thawed_anco_container++;
                if (out_outcome) *out_outcome = DIJUN_RK_THAW_OK_ANCO_CONTAINER;
            } else {
                if (stats) stats->thawed_ohos_native++;
                if (out_outcome) *out_outcome = DIJUN_RK_THAW_OK_OHOS_NATIVE;
            }
            return 0;
        }
    }
    if (saw_non_frozen) {
        if (stats) stats->skipped_not_frozen++;
        if (out_outcome) *out_outcome = DIJUN_RK_THAW_SKIPPED_NOT_FROZEN;
        return 0;
    }
    return last_err;
}

static int sleep_interruptible_ms(int stop_efd, uint32_t ms) {
    if (stop_efd < 0) {
        struct timespec ts;
        ts.tv_sec = (time_t)(ms / 1000U);
        ts.tv_nsec = (long)((ms % 1000U) * 1000000UL);
        (void)nanosleep(&ts, NULL);
        return 0;
    }
    struct pollfd pf = { .fd = stop_efd, .events = POLLIN, .revents = 0 };
    int pr = poll(&pf, 1U, (int)ms);
    if (pr > 0 && (pf.revents & POLLIN)) return 1;
    return 0;
}

int dijun_rk_run_loop(const dijun_rk_unfreeze_cfg_t *cfg,
                      int dev_fd_override,
                      int stop_efd,
                      dijun_rk_stats_t *stats) {
    if (!cfg) return -EINVAL;
    int owns_fd = (dev_fd_override < 0) ? 1 : 0;
    int dev_fd = dev_fd_override;
    uint32_t init_bo = cfg->backoff_init_ms ? cfg->backoff_init_ms : 10U;
    uint32_t max_bo  = cfg->backoff_max_ms ? cfg->backoff_max_ms : 1000U;
    uint32_t cur_bo  = init_bo;
    char carry[512];
    size_t carry_len = 0U;
    int carry_drop = 0;

    for (;;) {
        if (dev_fd < 0 && owns_fd) {
            carry_len = 0U;
            carry_drop = 0;
            dev_fd = open(cfg->dev_path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
            if (dev_fd < 0) {
                if (stats) {
                    stats->read_errors++;
                    stats->backoff_sleeps++;
                }
                if (sleep_interruptible_ms(stop_efd, cur_bo)) break;
                cur_bo = (cur_bo * 2U <= max_bo) ? (cur_bo * 2U) : max_bo;
                continue;
            }
            cur_bo = init_bo;
        }

        struct pollfd pfds[2];
        nfds_t nf = 0U;
        int d_idx = -1, s_idx = -1;
        if (dev_fd >= 0) {
            d_idx = (int)nf;
            pfds[nf++] = (struct pollfd){ .fd = dev_fd, .events = POLLIN, .revents = 0 };
        }
        if (stop_efd >= 0) {
            s_idx = (int)nf;
            pfds[nf++] = (struct pollfd){ .fd = stop_efd, .events = POLLIN, .revents = 0 };
        }
        if (nf == 0U) break;

        int prc = poll(pfds, nf, -1);
        if (prc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (s_idx >= 0 && (pfds[s_idx].revents & (POLLIN | POLLHUP | POLLERR))) {
            break;
        }
        /* Always drain POLLIN BEFORE handling POLLHUP/POLLERR so buffered burst events are never lost! */
        if (d_idx >= 0 && (pfds[d_idx].revents & POLLIN)) {
            for (int burst = 0; burst < 64; ++burst) {
                char rbuf[DIJUN_RK_UNFREEZE_READ_CAP];
                ssize_t n = read(dev_fd, rbuf, sizeof(rbuf) - 1U);
                if (n > 0) {
                    cur_bo = init_bo;
                    if (stats) stats->events_read++;
                    for (ssize_t i = 0; i < n; ++i) {
                        char ch = rbuf[i];
                        if (ch == '\n' || ch == '\r') {
                            if (!carry_drop && carry_len > 0U) {
                                carry[carry_len] = '\0';
                                dijun_rk_parsed_ev_t ev;
                                if (dijun_rk_parse_event_line(carry, &ev) == 0) {
                                    if (stats) stats->events_parsed++;
                                    (void)dijun_rk_dispatch_event(cfg, &ev, stats, NULL);
                                }
                            }
                            carry_len = 0U;
                            carry_drop = 0;
                        } else if (!carry_drop) {
                            if (carry_len + 1U < sizeof(carry)) {
                                carry[carry_len++] = ch;
                            } else {
                                carry_drop = 1; /* Oversized malformed line: discard until next newline */
                            }
                        }
                    }
                } else if (n == 0) {
                    if (!carry_drop && carry_len > 0U) {
                        carry[carry_len] = '\0';
                        dijun_rk_parsed_ev_t ev;
                        if (dijun_rk_parse_event_line(carry, &ev) == 0) {
                            if (stats) stats->events_parsed++;
                            (void)dijun_rk_dispatch_event(cfg, &ev, stats, NULL);
                        }
                        carry_len = 0U;
                    }
                    if (!owns_fd) goto done;
                    close(dev_fd);
                    dev_fd = -1;
                    break;
                } else {
                    if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                    if (errno == EINTR) continue;
                    /* -EINVAL / -EIO backoff prevents 100% CPU hot loop! */
                    if (stats) {
                        stats->read_errors++;
                        stats->backoff_sleeps++;
                    }
                    if (sleep_interruptible_ms(stop_efd, cur_bo)) goto done;
                    cur_bo = (cur_bo * 2U <= max_bo) ? (cur_bo * 2U) : max_bo;
                    break;
                }
            }
            continue;
        }
        if (d_idx >= 0 && (pfds[d_idx].revents & (POLLERR | POLLHUP | POLLNVAL))) {
            if (!carry_drop && carry_len > 0U) {
                carry[carry_len] = '\0';
                dijun_rk_parsed_ev_t ev;
                if (dijun_rk_parse_event_line(carry, &ev) == 0) {
                    if (stats) stats->events_parsed++;
                    (void)dijun_rk_dispatch_event(cfg, &ev, stats, NULL);
                }
                carry_len = 0U;
            }
            if (!owns_fd) break;
            close(dev_fd);
            dev_fd = -1;
            if (stats) stats->backoff_sleeps++;
            if (sleep_interruptible_ms(stop_efd, cur_bo)) break;
            cur_bo = (cur_bo * 2U <= max_bo) ? (cur_bo * 2U) : max_bo;
            continue;
        }
    }

done:
    if (owns_fd && dev_fd >= 0) close(dev_fd);
    return 0;
}
