/* SPDX-License-Identifier: MIT */
/*
 * dijun-sched-tune (R2): Static AArch64 OHOS-musl XRING O1 (o1asic) cgroup & cpufreq initializer.
 * - Dynamically detects cpuset attribute prefix (cpuset.cpus/cpuset.mems vs noprefix cpus/mems)
 * - Strictly whitelisted /dev/cpuset, /dev/cpuctl, policy{0,2,4,8}, and state snapshot file
 * - Supports --status / --dry-run / --apply / --restore (full ownership, mode & value rollback)
 * - Honors S4-C thermal ceilings (never raises scaling_max_freq above lower live limit)
 * - Zero writes to xm_power / charger / power_supply / Type-C paths
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

static const char BUILD_ID_TAG[] __attribute__((used)) = "dijun-sched-tune-m4-q0a-20261210";
static const char DEFAULT_STATE_REL[] = "data/vendor/dijun/dijun_sched_tune.state";

struct cluster_spec {
    const char *policy;
    uint32_t min_khz;
    uint32_t max_khz;
};

static const struct cluster_spec XRING_CLUSTERS[] = {
    { "policy0",  334230u, 1795200u },
    { "policy2",  417790u, 1891200u },
    { "policy4",  691200u, 3398400u },
    { "policy8", 1891200u, 3897600u },
};

struct cpuset_spec {
    const char *subdir; /* "" for root /dev/cpuset */
    const char *cpus;
};

static const struct cpuset_spec CPUSET_GROUPS[] = {
    { "",                  "0-9" },
    { "foreground",        "0-9" },
    { "background",        "0-3" },
    { "top-app",           "0-9" },
    { "system-background", "0-5" },
    { "key-background",    "0-7" },
    { "graphic",           "0-9" },
    { "graphic-high",      "0-9" },
    { "graphic-normal",    "0-7" },
    { "boost",             "2-9" },
    { "self-render",       "0-9" },
    { "vip",               "0-9" },
};

struct cpuctl_spec {
    const char *subdir;
    int uclamp_min;
    int uclamp_max;
};

static const struct cpuctl_spec CPUCTL_GROUPS[] = {
    { "",                  0,  100 },
    { "foreground",        11, 100 },
    { "background",        0,   64 },
    { "top-app",           19, 100 },
    { "system-background", 0,   80 },
    { "key-background",    0,   90 },
    { "graphic",           19, 100 },
    { "graphic-high",      25, 100 },
    { "graphic-normal",    11, 100 },
    { "boost",             25, 100 },
    { "self-render",       19, 100 },
};

/* Baseline snapshot fallback matching pre_cgroup_policy_snapshot.json */
struct fallback_owner_perm {
    const char *rel;
    uid_t uid;
    gid_t gid;
    mode_t mode;
    const char *val; /* NULL if only ownership/mode should be restored */
};

static int path_is_safe_rel(const char *rel)
{
    if (!rel || rel[0] == '\0' || rel[0] == '/')
        return 0;
    if (strstr(rel, "..") != NULL)
        return 0;

    static const char *const prefixes[] = {
        "dev/cpuset",
        "dev/cpuctl",
        "sys/devices/system/cpu/cpufreq/policy0/",
        "sys/devices/system/cpu/cpufreq/policy2/",
        "sys/devices/system/cpu/cpufreq/policy4/",
        "sys/devices/system/cpu/cpufreq/policy8/",
        "sys/devices/system/cpu/online",
        "data/vendor/dijun",
    };
    for (size_t i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++) {
        size_t len = strlen(prefixes[i]);
        if (strcmp(rel, prefixes[i]) == 0)
            return 1;
        if (prefixes[i][len - 1] == '/') {
            if (strncmp(rel, prefixes[i], len) == 0)
                return 1;
        } else if (strncmp(rel, prefixes[i], len) == 0 && rel[len] == '/') {
            return 1;
        }
    }
    return 0;
}

static int build_abs_path(char *dst, size_t cap, const char *sysroot, const char *rel)
{
    if (!path_is_safe_rel(rel))
        return -EACCES;
    int n;
    if (strcmp(sysroot, "/") == 0) {
        n = snprintf(dst, cap, "/%s", rel);
    } else {
        size_t slen = strlen(sysroot);
        while (slen > 1 && sysroot[slen - 1] == '/')
            slen--;
        n = snprintf(dst, cap, "%.*s/%s", (int)slen, sysroot, rel);
    }
    if (n < 0 || (size_t)n >= cap)
        return -ENAMETOOLONG;
    return 0;
}

static int rel_exists(const char *sysroot, const char *rel)
{
    char full[PATH_MAX];
    struct stat st;
    if (build_abs_path(full, sizeof(full), sysroot, rel) != 0)
        return 0;
    return (lstat(full, &st) == 0) ? 1 : 0;
}

static int rel_is_dir(const char *sysroot, const char *rel)
{
    char full[PATH_MAX];
    struct stat st;
    if (build_abs_path(full, sizeof(full), sysroot, rel) != 0)
        return 0;
    return (lstat(full, &st) == 0 && S_ISDIR(st.st_mode)) ? 1 : 0;
}

static int detect_cpuset_uses_prefix(const char *sysroot)
{
    if (rel_exists(sysroot, "dev/cpuset/cpuset.cpus") ||
        rel_exists(sysroot, "dev/cpuset/cpuset.mems"))
        return 1;
    if (rel_exists(sysroot, "dev/cpuset/cpus") ||
        rel_exists(sysroot, "dev/cpuset/mems"))
        return 0;
    if (rel_exists(sysroot, "dev/cpuset/foreground/cpuset.cpus"))
        return 1;
    if (rel_exists(sysroot, "dev/cpuset/foreground/cpus"))
        return 0;
    return 1; /* Linux default cgroup v1 cpuset mount without noprefix */
}

static void resolve_cpuset_attr(const char *sysroot, const char *dir_rel, const char *attr,
                                char *out_rel, size_t cap)
{
    char prefixed[192], plain[192];
    snprintf(prefixed, sizeof(prefixed), "%s/cpuset.%s", dir_rel, attr);
    snprintf(plain, sizeof(plain), "%s/%s", dir_rel, attr);

    if (rel_exists(sysroot, prefixed)) {
        snprintf(out_rel, cap, "%s", prefixed);
        return;
    }
    if (rel_exists(sysroot, plain)) {
        snprintf(out_rel, cap, "%s", plain);
        return;
    }
    if (detect_cpuset_uses_prefix(sysroot))
        snprintf(out_rel, cap, "%s", prefixed);
    else
        snprintf(out_rel, cap, "%s", plain);
}

static int read_str_ro(const char *sysroot, const char *rel, char *buf, size_t cap)
{
    char full[PATH_MAX];
    int rc = build_abs_path(full, sizeof(full), sysroot, rel);
    if (rc != 0)
        return rc;
    int fd = open(full, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -errno;
    ssize_t n = read(fd, buf, cap - 1);
    int saved = errno;
    close(fd);
    if (n < 0)
        return -saved;
    buf[n] = '\0';
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == ' ' || buf[n - 1] == '\t'))
        buf[--n] = '\0';
    return 0;
}

static int read_u32_ro(const char *sysroot, const char *rel, uint32_t *out)
{
    char buf[64];
    int rc = read_str_ro(sysroot, rel, buf, sizeof(buf));
    if (rc != 0)
        return rc;
    char *end = NULL;
    errno = 0;
    unsigned long v = strtoul(buf, &end, 10);
    if (errno != 0 || end == buf || *end != '\0' || v > UINT32_MAX)
        return -EINVAL;
    *out = (uint32_t)v;
    return 0;
}

static int write_str_safe(const char *sysroot, const char *rel, const char *val, int dry_run,
                          const char *tag)
{
    char full[PATH_MAX];
    int rc = build_abs_path(full, sizeof(full), sysroot, rel);
    if (rc != 0)
        return rc;
    if (dry_run) {
        printf("DRYRUN_WRITE path=%s val=\"%s\" tag=%s\n", full, val, tag);
        return 0;
    }
    int fd = open(full, O_WRONLY | O_TRUNC | O_CLOEXEC);
    if (fd < 0)
        return -errno;
    size_t len = strlen(val);
    ssize_t w = write(fd, val, len);
    int saved = errno;
    close(fd);
    if (w < 0 || (size_t)w != len)
        return w < 0 ? -saved : -EIO;
    return 0;
}

static void chmod_chown_best_effort(const char *sysroot, const char *rel, uid_t uid, gid_t gid,
                                    mode_t mode, int dry_run, int do_chown)
{
    char full[PATH_MAX];
    if (build_abs_path(full, sizeof(full), sysroot, rel) != 0)
        return;
    if (dry_run)
        return;
    struct stat st;
    if (lstat(full, &st) != 0 || S_ISLNK(st.st_mode))
        return;
    (void)chmod(full, mode);
    if (do_chown) {
        if (chown(full, uid, gid) != 0) { /* best effort */ }
    }
}

static int ensure_dir_safe_track(const char *sysroot, const char *rel, int dry_run, int *created_out)
{
    char full[PATH_MAX];
    if (created_out)
        *created_out = 0;
    int rc = build_abs_path(full, sizeof(full), sysroot, rel);
    if (rc != 0)
        return rc;
    if (rel_is_dir(sysroot, rel))
        return 0;
    if (dry_run) {
        printf("DRYRUN_MKDIR path=%s\n", full);
        return 0;
    }
    if (mkdir(full, 0755) == 0) {
        if (created_out)
            *created_out = 1;
        return 0;
    }
    if (errno == EEXIST)
        return 0;
    return -errno;
}

static void ensure_parent_dirs(const char *abs_file)
{
    char tmp[PATH_MAX];
    snprintf(tmp, sizeof(tmp), "%s", abs_file);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
}

static int parse_max_online_cpu(const char *sysroot)
{
    char online[64];
    if (read_str_ro(sysroot, "sys/devices/system/cpu/online", online, sizeof(online)) != 0)
        return 9;
    int max_cpu = 0;
    const char *p = online;
    while (*p) {
        while (*p && (*p < '0' || *p > '9'))
            p++;
        if (!*p)
            break;
        char *end = NULL;
        long v = strtol(p, &end, 10);
        if (v > max_cpu && v <= 63)
            max_cpu = (int)v;
        p = end;
    }
    return max_cpu;
}

static void clamp_cpuset_str(const char *spec, int max_cpu, char *out, size_t cap)
{
    int lo = 0, hi = max_cpu;
    if (sscanf(spec, "%d-%d", &lo, &hi) == 2) {
        if (lo < 0) lo = 0;
        if (lo > max_cpu) lo = max_cpu;
        if (hi > max_cpu) hi = max_cpu;
        if (hi < lo) hi = lo;
        snprintf(out, cap, (lo == hi) ? "%d" : "%d-%d", lo, hi);
    } else {
        snprintf(out, cap, "0-%d", max_cpu);
    }
}

static void hex_encode(const char *in, char *out, size_t cap)
{
    static const char hex[] = "0123456789abcdef";
    if (!in || in[0] == '\0') {
        snprintf(out, cap, "-");
        return;
    }
    size_t pos = 0;
    for (const unsigned char *p = (const unsigned char *)in; *p && pos + 2 < cap; p++) {
        out[pos++] = hex[(*p >> 4) & 0xf];
        out[pos++] = hex[*p & 0xf];
    }
    out[pos] = '\0';
}

static int hex_decode(const char *in, char *out, size_t cap)
{
    if (!in || strcmp(in, "-") == 0) {
        if (cap > 0) out[0] = '\0';
        return 0;
    }
    size_t len = strlen(in);
    if ((len % 2) != 0)
        return -1;
    size_t pos = 0;
    for (size_t i = 0; i < len && pos + 1 < cap; i += 2) {
        unsigned int b = 0;
        if (sscanf(in + i, "%2x", &b) != 1)
            return -1;
        out[pos++] = (char)b;
    }
    out[pos] = '\0';
    return 0;
}

static void snapshot_record_file(FILE *sf, const char *sysroot, const char *rel, int record_value)
{
    if (!sf)
        return;
    char full[PATH_MAX];
    struct stat st;
    if (build_abs_path(full, sizeof(full), sysroot, rel) != 0)
        return;
    if (lstat(full, &st) != 0 || S_ISLNK(st.st_mode) || S_ISDIR(st.st_mode))
        return;
    char val_buf[256] = "";
    char hex_buf[520] = "SKIP";
    if (record_value) {
        if (read_str_ro(sysroot, rel, val_buf, sizeof(val_buf)) == 0) {
            hex_encode(val_buf, hex_buf, sizeof(hex_buf));
        } else {
            snprintf(hex_buf, sizeof(hex_buf), "SKIP");
        }
    }
    fprintf(sf, "F\t%s\t%u\t%u\t%04o\t%s\n",
            rel, (unsigned)st.st_uid, (unsigned)st.st_gid, (unsigned)(st.st_mode & 07777), hex_buf);
}

static int apply_tuning(const char *sysroot, const char *state_rel,
                        uid_t uid, gid_t gid, int dry_run, int do_chown)
{
    int max_cpu = parse_max_online_cpu(sysroot);
    int use_prefix = detect_cpuset_uses_prefix(sysroot);
    int touched_cpuset = 0, touched_cpuctl = 0, touched_policy = 0, err_count = 0;

    FILE *sf = NULL;
    char state_full[PATH_MAX];
    char state_tmp[PATH_MAX + 16];
    int write_state = 0;
    if (!dry_run && build_abs_path(state_full, sizeof(state_full), sysroot, state_rel) == 0) {
        struct stat sst;
        if (lstat(state_full, &sst) != 0) {
            ensure_parent_dirs(state_full);
            snprintf(state_tmp, sizeof(state_tmp), "%s.tmp", state_full);
            struct stat tst;
            if (lstat(state_tmp, &tst) == 0 && S_ISREG(tst.st_mode))
                (void)unlink(state_tmp);
            int sfd = open(state_tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
            if (sfd >= 0) {
                sf = fdopen(sfd, "w");
                if (sf) {
                    write_state = 1;
                    fprintf(sf, "# dijun-sched-tune-state-v2\n");
                } else {
                    close(sfd);
                    (void)unlink(state_tmp);
                }
            }
        }
    }

    for (size_t i = 0; i < sizeof(CPUSET_GROUPS) / sizeof(CPUSET_GROUPS[0]); i++) {
        const struct cpuset_spec *g = &CPUSET_GROUPS[i];
        char dir_rel[128], cpus_rel[192], mems_rel[192], procs_rel[192], tasks_rel[192];
        int dir_created = 0;
        if (g->subdir[0] == '\0') {
            snprintf(dir_rel, sizeof(dir_rel), "dev/cpuset");
        } else {
            snprintf(dir_rel, sizeof(dir_rel), "dev/cpuset/%s", g->subdir);
            if (ensure_dir_safe_track(sysroot, dir_rel, dry_run, &dir_created) != 0)
                err_count++;
            if (dir_created && sf)
                fprintf(sf, "D\t%s\n", dir_rel);
        }
        resolve_cpuset_attr(sysroot, dir_rel, "cpus", cpus_rel, sizeof(cpus_rel));
        resolve_cpuset_attr(sysroot, dir_rel, "mems", mems_rel, sizeof(mems_rel));
        snprintf(procs_rel, sizeof(procs_rel), "%s/cgroup.procs", dir_rel);
        snprintf(tasks_rel, sizeof(tasks_rel), "%s/tasks", dir_rel);

        if (sf && !dir_created) {
            snapshot_record_file(sf, sysroot, cpus_rel, (g->subdir[0] != '\0'));
            snapshot_record_file(sf, sysroot, mems_rel, (g->subdir[0] != '\0'));
            snapshot_record_file(sf, sysroot, procs_rel, 0);
            snapshot_record_file(sf, sysroot, tasks_rel, 0);
            if (g->subdir[0] == '\0')
                snapshot_record_file(sf, sysroot, "dev/cpuset/cgroup.clone_children", 1);
        }

        if (g->subdir[0] != '\0') {
            char clamped[32];
            clamp_cpuset_str(g->cpus, max_cpu, clamped, sizeof(clamped));
            int m_rc = write_str_safe(sysroot, mems_rel, "0", dry_run, "cpuset_mems");
            int c_rc = write_str_safe(sysroot, cpus_rel, clamped, dry_run, "cpuset_cpus");
            if (m_rc == 0 && c_rc == 0)
                touched_cpuset++;
            else
                err_count++;
        } else {
            (void)write_str_safe(sysroot, "dev/cpuset/cgroup.clone_children", "1", dry_run, "clone_children");
        }
        chmod_chown_best_effort(sysroot, procs_rel, uid, gid, 0664, dry_run, do_chown);
        chmod_chown_best_effort(sysroot, tasks_rel, uid, gid, 0664, dry_run, do_chown);
        chmod_chown_best_effort(sysroot, cpus_rel, uid, gid, 0664, dry_run, do_chown);
        chmod_chown_best_effort(sysroot, mems_rel, uid, gid, 0664, dry_run, do_chown);
    }

    for (size_t i = 0; i < sizeof(CPUCTL_GROUPS) / sizeof(CPUCTL_GROUPS[0]); i++) {
        const struct cpuctl_spec *g = &CPUCTL_GROUPS[i];
        char dir_rel[128], umin_rel[192], umax_rel[192], procs_rel[192], tasks_rel[192], val_buf[16];
        int dir_created = 0;
        if (g->subdir[0] == '\0') {
            snprintf(dir_rel, sizeof(dir_rel), "dev/cpuctl");
        } else {
            snprintf(dir_rel, sizeof(dir_rel), "dev/cpuctl/%s", g->subdir);
            (void)ensure_dir_safe_track(sysroot, dir_rel, dry_run, &dir_created);
            if (dir_created && sf)
                fprintf(sf, "D\t%s\n", dir_rel);
        }
        snprintf(umin_rel, sizeof(umin_rel), "%s/cpu.uclamp.min", dir_rel);
        snprintf(umax_rel, sizeof(umax_rel), "%s/cpu.uclamp.max", dir_rel);
        snprintf(procs_rel, sizeof(procs_rel), "%s/cgroup.procs", dir_rel);
        snprintf(tasks_rel, sizeof(tasks_rel), "%s/tasks", dir_rel);

        if (sf && !dir_created) {
            snapshot_record_file(sf, sysroot, umin_rel, (g->subdir[0] != '\0'));
            snapshot_record_file(sf, sysroot, umax_rel, (g->subdir[0] != '\0'));
            snapshot_record_file(sf, sysroot, procs_rel, 0);
            snapshot_record_file(sf, sysroot, tasks_rel, 0);
        }

        if (g->subdir[0] != '\0') {
            snprintf(val_buf, sizeof(val_buf), "%d", g->uclamp_min);
            if (write_str_safe(sysroot, umin_rel, val_buf, dry_run, "uclamp_min") == 0)
                touched_cpuctl++;
            snprintf(val_buf, sizeof(val_buf), "%d", g->uclamp_max);
            (void)write_str_safe(sysroot, umax_rel, val_buf, dry_run, "uclamp_max");
        }

        chmod_chown_best_effort(sysroot, umin_rel, uid, gid, 0664, dry_run, do_chown);
        chmod_chown_best_effort(sysroot, umax_rel, uid, gid, 0664, dry_run, do_chown);
        chmod_chown_best_effort(sysroot, procs_rel, uid, gid, 0664, dry_run, do_chown);
        chmod_chown_best_effort(sysroot, tasks_rel, uid, gid, 0664, dry_run, do_chown);
    }

    for (size_t i = 0; i < sizeof(XRING_CLUSTERS) / sizeof(XRING_CLUSTERS[0]); i++) {
        const struct cluster_spec *c = &XRING_CLUSTERS[i];
        char min_rel[128], max_rel[128], gov_rel[128], buf[32], gov[32];
        snprintf(min_rel, sizeof(min_rel), "sys/devices/system/cpu/cpufreq/%s/scaling_min_freq", c->policy);
        snprintf(max_rel, sizeof(max_rel), "sys/devices/system/cpu/cpufreq/%s/scaling_max_freq", c->policy);
        snprintf(gov_rel, sizeof(gov_rel), "sys/devices/system/cpu/cpufreq/%s/scaling_governor", c->policy);

        uint32_t cur_max = 0;
        if (read_u32_ro(sysroot, max_rel, &cur_max) != 0)
            continue;

        if (sf) {
            snapshot_record_file(sf, sysroot, max_rel, 1);
            snapshot_record_file(sf, sysroot, min_rel, 1);
            snapshot_record_file(sf, sysroot, gov_rel, 1);
        }

        chmod_chown_best_effort(sysroot, min_rel, uid, gid, 0664, dry_run, do_chown);
        chmod_chown_best_effort(sysroot, max_rel, uid, gid, 0664, dry_run, do_chown);
        chmod_chown_best_effort(sysroot, gov_rel, uid, gid, 0664, dry_run, do_chown);

        /* Strict S4-C compatibility: never raise scaling_max_freq above lower live limit */
        uint32_t target_max = (cur_max > 0 && cur_max < c->max_khz) ? cur_max : c->max_khz;
        uint32_t target_min = (c->min_khz <= target_max) ? c->min_khz : target_max;

        snprintf(buf, sizeof(buf), "%u", target_min);
        if (write_str_safe(sysroot, min_rel, buf, dry_run, "scaling_min_freq") == 0)
            touched_policy++;
        if (cur_max > c->max_khz) {
            snprintf(buf, sizeof(buf), "%u", c->max_khz);
            (void)write_str_safe(sysroot, max_rel, buf, dry_run, "clamp_max_freq");
        }

        if (read_str_ro(sysroot, gov_rel, gov, sizeof(gov)) == 0) {
            printf("CLUSTER policy=%s gov=%s live_max=%u target_min=%u ceiling_max=%u thermal_throttled=%d\n",
                   c->policy, gov, cur_max, target_min, target_max, (cur_max < c->max_khz) ? 1 : 0);
        }
    }

    if (write_state && sf) {
        fclose(sf);
        if (rename(state_tmp, state_full) != 0)
            (void)unlink(state_tmp);
    }

    printf("SCHED_TUNE_SUMMARY dry_run=%d max_cpu=%d cpuset_prefix=%d cpuset=%d cpuctl=%d policies=%d errs=%d uid=%u gid=%u\n",
           dry_run, max_cpu, use_prefix, touched_cpuset, touched_cpuctl, touched_policy, err_count,
           (unsigned)uid, (unsigned)gid);
    return (err_count > 0 && !dry_run) ? 1 : 0;
}

static int write_restored_value(const char *sysroot, const char *rel, const char *val, int dry_run)
{
    int rc = write_str_safe(sysroot, rel, val, dry_run, "restore_val");
    if (rc != 0 && !dry_run && strstr(rel, "cpu.uclamp.") != NULL && strchr(val, '.') != NULL) {
        /* Kernel prints uclamp.min as "0.00" but expects integer percentage on write */
        char *end = NULL;
        double d = strtod(val, &end);
        if (end != val) {
            long iv = (long)(d + 0.5);
            if (iv < 0) iv = 0;
            if (iv > 100) iv = 100;
            char ibuf[16];
            snprintf(ibuf, sizeof(ibuf), "%ld", iv);
            rc = write_str_safe(sysroot, rel, ibuf, dry_run, "restore_uclamp_int");
        }
    }
    return rc;
}

struct state_entry {
    char kind; /* 'D' or 'F' */
    char rel[192];
    uid_t uid;
    gid_t gid;
    mode_t mode;
    int has_val;
    char val[256];
};

static int restore_from_snapshot(const char *sysroot, const char *state_full, int dry_run, int do_chown)
{
    FILE *sf = fopen(state_full, "r");
    if (!sf)
        return -errno;

    size_t cap = 128, cnt = 0;
    struct state_entry *items = (struct state_entry *)calloc(cap, sizeof(*items));
    if (!items) {
        fclose(sf);
        return -ENOMEM;
    }

    char line[1024];
    while (fgets(line, sizeof(line), sf) != NULL) {
        size_t ln = strlen(line);
        while (ln > 0 && (line[ln - 1] == '\n' || line[ln - 1] == '\r'))
            line[--ln] = '\0';
        if (ln == 0 || line[0] == '#')
            continue;
        if (cnt == cap) {
            size_t ncap = cap * 2;
            struct state_entry *nitems = (struct state_entry *)realloc(items, ncap * sizeof(*items));
            if (!nitems) {
                free(items);
                fclose(sf);
                return -ENOMEM;
            }
            items = nitems;
            cap = ncap;
        }
        struct state_entry *e = &items[cnt];
        memset(e, 0, sizeof(*e));
        if (line[0] == 'D' && line[1] == '\t') {
            e->kind = 'D';
            if (strlen(line + 2) >= sizeof(e->rel)) continue;
            memcpy(e->rel, line + 2, strlen(line + 2) + 1);
            if (path_is_safe_rel(e->rel))
                cnt++;
        } else if (line[0] == 'F' && line[1] == '\t') {
            char *p1 = line + 2;
            char *t1 = strchr(p1, '\t'); if (!t1) continue;
            *t1++ = '\0';
            char *t2 = strchr(t1, '\t'); if (!t2) continue;
            *t2++ = '\0';
            char *t3 = strchr(t2, '\t'); if (!t3) continue;
            *t3++ = '\0';
            char *t4 = strchr(t3, '\t'); if (!t4) continue;
            *t4++ = '\0';
            unsigned long u = strtoul(t1, NULL, 10);
            unsigned long g = strtoul(t2, NULL, 10);
            unsigned long m = strtoul(t3, NULL, 8);
            e->kind = 'F';
            if (strlen(p1) >= sizeof(e->rel)) continue;
            memcpy(e->rel, p1, strlen(p1) + 1);
            if (!path_is_safe_rel(e->rel))
                continue;
            e->uid = (uid_t)u;
            e->gid = (gid_t)g;
            e->mode = (mode_t)m;
            if (strcmp(t4, "SKIP") == 0) {
                e->has_val = 0;
            } else if (hex_decode(t4, e->val, sizeof(e->val)) == 0) {
                e->has_val = 1;
            }
            cnt++;
        }
    }
    fclose(sf);

    int restored_vals = 0, restored_stats = 0, removed_dirs = 0, errs = 0;

    /* Pass 1: Restore values (scaling_max_freq before scaling_min_freq is already file order) */
    for (size_t i = 0; i < cnt; i++) {
        if (items[i].kind != 'F' || !items[i].has_val)
            continue;
        if (write_restored_value(sysroot, items[i].rel, items[i].val, dry_run) == 0)
            restored_vals++;
        else if (!dry_run)
            errs++;
    }

    /* Pass 2: Restore ownership & permissions */
    for (size_t i = 0; i < cnt; i++) {
        if (items[i].kind != 'F')
            continue;
        char full[PATH_MAX];
        if (build_abs_path(full, sizeof(full), sysroot, items[i].rel) != 0)
            continue;
        if (dry_run) {
            printf("DRYRUN_CHMOD_CHOWN path=%s uid=%u gid=%u mode=%04o\n",
                   full, (unsigned)items[i].uid, (unsigned)items[i].gid, (unsigned)items[i].mode);
            restored_stats++;
            continue;
        }
        struct stat st;
        if (lstat(full, &st) != 0 || S_ISLNK(st.st_mode))
            continue;
        if (do_chown) {
            if (chown(full, items[i].uid, items[i].gid) != 0) { /* best effort */ }
        }
        if (chmod(full, items[i].mode) == 0)
            restored_stats++;
    }

    /* Pass 3: Remove newly created directories in reverse order (e.g., dev/cpuset/vip) */
    for (size_t i = cnt; i > 0; i--) {
        const struct state_entry *e = &items[i - 1];
        if (e->kind != 'D')
            continue;
        char full[PATH_MAX];
        if (build_abs_path(full, sizeof(full), sysroot, e->rel) != 0)
            continue;
        if (dry_run) {
            printf("DRYRUN_RMDIR path=%s\n", full);
            removed_dirs++;
            continue;
        }
        if (rel_is_dir(sysroot, e->rel)) {
            if (rmdir(full) == 0)
                removed_dirs++;
            else
                errs++;
        }
    }

    if (!dry_run && errs == 0)
        (void)unlink(state_full);

    free(items);
    printf("SCHED_RESTORE_SUMMARY dry_run=%d mode=snapshot vals=%d stats=%d dirs=%d errs=%d\n",
           dry_run, restored_vals, restored_stats, removed_dirs, errs);
    return (errs > 0 && !dry_run) ? 1 : 0;
}

static int restore_fallback_defaults(const char *sysroot, int dry_run, int do_chown)
{
    int restored_vals = 0, restored_stats = 0, removed_dirs = 0, errs = 0;

    static const struct {
        const char *subdir;
        const char *cpus;
    } stock_cpuset[] = {
        { "",                  NULL },
        { "foreground",        "0-8" },
        { "background",        "0-3" },
        { "top-app",           "0-8" },
        { "system-background", "0-3" },
        { "key-background",    "0-3" },
        { "graphic",           "0-8" },
        { "graphic-high",      "0-8" },
        { "graphic-normal",    "0-8" },
        { "boost",             "0-8" },
        { "self-render",       "0-8" },
    };

    for (size_t i = 0; i < sizeof(stock_cpuset) / sizeof(stock_cpuset[0]); i++) {
        char dir_rel[128], cpus_rel[192], mems_rel[192], procs_rel[192], tasks_rel[192];
        if (stock_cpuset[i].subdir[0] == '\0')
            snprintf(dir_rel, sizeof(dir_rel), "dev/cpuset");
        else
            snprintf(dir_rel, sizeof(dir_rel), "dev/cpuset/%s", stock_cpuset[i].subdir);
        resolve_cpuset_attr(sysroot, dir_rel, "cpus", cpus_rel, sizeof(cpus_rel));
        resolve_cpuset_attr(sysroot, dir_rel, "mems", mems_rel, sizeof(mems_rel));
        snprintf(procs_rel, sizeof(procs_rel), "%s/cgroup.procs", dir_rel);
        snprintf(tasks_rel, sizeof(tasks_rel), "%s/tasks", dir_rel);

        if (stock_cpuset[i].cpus) {
            if (write_str_safe(sysroot, cpus_rel, stock_cpuset[i].cpus, dry_run, "fallback_cpus") == 0)
                restored_vals++;
            if (write_str_safe(sysroot, mems_rel, "0", dry_run, "fallback_mems") == 0)
                restored_vals++;
        }
        chmod_chown_best_effort(sysroot, cpus_rel, 1096, 1096, 0644, dry_run, do_chown);
        chmod_chown_best_effort(sysroot, mems_rel, 1096, 1096, 0644, dry_run, do_chown);
        chmod_chown_best_effort(sysroot, procs_rel, 1000, 1000, 0664, dry_run, do_chown);
        chmod_chown_best_effort(sysroot, tasks_rel, 1000, 1000, 0664, dry_run, do_chown);
        restored_stats += 2;
    }

    char vip_full[PATH_MAX];
    if (build_abs_path(vip_full, sizeof(vip_full), sysroot, "dev/cpuset/vip") == 0 &&
        rel_is_dir(sysroot, "dev/cpuset/vip")) {
        if (dry_run) {
            printf("DRYRUN_RMDIR path=%s\n", vip_full);
            removed_dirs++;
        } else if (rmdir(vip_full) == 0) {
            removed_dirs++;
        } else {
            errs++;
        }
    }

    for (size_t i = 0; i < sizeof(CPUCTL_GROUPS) / sizeof(CPUCTL_GROUPS[0]); i++) {
        const struct cpuctl_spec *g = &CPUCTL_GROUPS[i];
        char dir_rel[128], umin_rel[192], umax_rel[192], procs_rel[192], tasks_rel[192];
        if (g->subdir[0] == '\0')
            snprintf(dir_rel, sizeof(dir_rel), "dev/cpuctl");
        else
            snprintf(dir_rel, sizeof(dir_rel), "dev/cpuctl/%s", g->subdir);
        snprintf(umin_rel, sizeof(umin_rel), "%s/cpu.uclamp.min", dir_rel);
        snprintf(umax_rel, sizeof(umax_rel), "%s/cpu.uclamp.max", dir_rel);
        snprintf(procs_rel, sizeof(procs_rel), "%s/cgroup.procs", dir_rel);
        snprintf(tasks_rel, sizeof(tasks_rel), "%s/tasks", dir_rel);
        if (g->subdir[0] != '\0') {
            if (write_str_safe(sysroot, umin_rel, "0", dry_run, "fallback_umin") == 0)
                restored_vals++;
            if (write_str_safe(sysroot, umax_rel, "max", dry_run, "fallback_umax") == 0)
                restored_vals++;
        }
        chmod_chown_best_effort(sysroot, umin_rel, 0, 0, 0644, dry_run, do_chown);
        chmod_chown_best_effort(sysroot, umax_rel, 0, 0, 0644, dry_run, do_chown);
        chmod_chown_best_effort(sysroot, procs_rel, 1000, 1000, 0664, dry_run, do_chown);
        chmod_chown_best_effort(sysroot, tasks_rel, 1000, 1000, 0664, dry_run, do_chown);
        restored_stats += 2;
    }

    for (size_t i = 0; i < sizeof(XRING_CLUSTERS) / sizeof(XRING_CLUSTERS[0]); i++) {
        const struct cluster_spec *c = &XRING_CLUSTERS[i];
        char min_rel[128], max_rel[128], gov_rel[128], buf[32];
        snprintf(min_rel, sizeof(min_rel), "sys/devices/system/cpu/cpufreq/%s/scaling_min_freq", c->policy);
        snprintf(max_rel, sizeof(max_rel), "sys/devices/system/cpu/cpufreq/%s/scaling_max_freq", c->policy);
        snprintf(gov_rel, sizeof(gov_rel), "sys/devices/system/cpu/cpufreq/%s/scaling_governor", c->policy);

        snprintf(buf, sizeof(buf), "%u", c->max_khz);
        (void)write_str_safe(sysroot, max_rel, buf, dry_run, "fallback_max");
        snprintf(buf, sizeof(buf), "%u", c->min_khz);
        if (write_str_safe(sysroot, min_rel, buf, dry_run, "fallback_min") == 0)
            restored_vals++;
        chmod_chown_best_effort(sysroot, min_rel, 0, 0, 0644, dry_run, do_chown);
        chmod_chown_best_effort(sysroot, max_rel, 0, 0, 0644, dry_run, do_chown);
        if (strcmp(c->policy, "policy0") == 0 || strcmp(c->policy, "policy2") == 0)
            chmod_chown_best_effort(sysroot, gov_rel, 1000, 1000, 0660, dry_run, do_chown);
        else
            chmod_chown_best_effort(sysroot, gov_rel, 0, 0, 0644, dry_run, do_chown);
        restored_stats++;
    }

    printf("SCHED_RESTORE_SUMMARY dry_run=%d mode=fallback vals=%d stats=%d dirs=%d errs=%d\n",
           dry_run, restored_vals, restored_stats, removed_dirs, errs);
    return (errs > 0 && !dry_run) ? 1 : 0;
}

static int restore_tuning(const char *sysroot, const char *state_rel, int dry_run, int do_chown)
{
    char state_full[PATH_MAX];
    if (build_abs_path(state_full, sizeof(state_full), sysroot, state_rel) == 0) {
        struct stat st;
        if (lstat(state_full, &st) == 0 && S_ISREG(st.st_mode))
            return restore_from_snapshot(sysroot, state_full, dry_run, do_chown);
    }
    return restore_fallback_defaults(sysroot, dry_run, do_chown);
}

static int print_status(const char *sysroot)
{
    int max_cpu = parse_max_online_cpu(sysroot);
    int use_prefix = detect_cpuset_uses_prefix(sysroot);
    printf("SCHED_STATUS sysroot=%s max_cpu=%d cpuset_prefix=%d build=%s\n",
           sysroot, max_cpu, use_prefix, BUILD_ID_TAG);
    for (size_t i = 0; i < sizeof(XRING_CLUSTERS) / sizeof(XRING_CLUSTERS[0]); i++) {
        const struct cluster_spec *c = &XRING_CLUSTERS[i];
        char min_rel[128], max_rel[128], gov_rel[128], gov[32] = "unknown";
        uint32_t cur_min = 0, cur_max = 0;
        snprintf(min_rel, sizeof(min_rel), "sys/devices/system/cpu/cpufreq/%s/scaling_min_freq", c->policy);
        snprintf(max_rel, sizeof(max_rel), "sys/devices/system/cpu/cpufreq/%s/scaling_max_freq", c->policy);
        snprintf(gov_rel, sizeof(gov_rel), "sys/devices/system/cpu/cpufreq/%s/scaling_governor", c->policy);
        (void)read_u32_ro(sysroot, min_rel, &cur_min);
        (void)read_u32_ro(sysroot, max_rel, &cur_max);
        (void)read_str_ro(sysroot, gov_rel, gov, sizeof(gov));
        printf("  %s: gov=%s min=%u max=%u s4c_throttled=%d\n",
               c->policy, gov, cur_min, cur_max, (cur_max > 0 && cur_max < c->max_khz) ? 1 : 0);
    }
    return 0;
}

int main(int argc, char **argv)
{
    const char *sysroot = "/";
    const char *state_rel = DEFAULT_STATE_REL;
    uid_t uid = 1096; /* resource_schedule_service default uid */
    gid_t gid = 1000; /* system group: keeps policy{0,2,4,8} writable by dijun_xring_thermd & ressched */
    int dry_run = 0;
    int status_only = 0;
    int restore_only = 0;
    int do_chown = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--sysroot") == 0 && i + 1 < argc) {
            sysroot = argv[++i];
        } else if (strcmp(argv[i], "--state-rel") == 0 && i + 1 < argc) {
            state_rel = argv[++i];
        } else if (strcmp(argv[i], "--uid") == 0 && i + 1 < argc) {
            uid = (uid_t)strtoul(argv[++i], NULL, 10);
            do_chown = 1;
        } else if (strcmp(argv[i], "--gid") == 0 && i + 1 < argc) {
            gid = (gid_t)strtoul(argv[++i], NULL, 10);
            do_chown = 1;
        } else if (strcmp(argv[i], "--dry-run") == 0) {
            dry_run = 1;
        } else if (strcmp(argv[i], "--apply") == 0) {
            restore_only = 0;
        } else if (strcmp(argv[i], "--restore") == 0) {
            restore_only = 1;
        } else if (strcmp(argv[i], "--status") == 0) {
            status_only = 1;
        } else if (strcmp(argv[i], "--help") == 0) {
            printf("Usage: %s [--sysroot DIR] [--state-rel REL] [--uid N --gid N] [--dry-run] [--apply|--restore|--status]\n", argv[0]);
            return 0;
        } else {
            fprintf(stderr, "Unknown arg: %s\n", argv[i]);
            return 2;
        }
    }

    if (geteuid() == 0 && strcmp(sysroot, "/") == 0)
        do_chown = 1;

    if (status_only)
        return print_status(sysroot);
    if (restore_only)
        return restore_tuning(sysroot, state_rel, dry_run, do_chown);
    return apply_tuning(sysroot, state_rel, uid, gid, dry_run, do_chown);
}
