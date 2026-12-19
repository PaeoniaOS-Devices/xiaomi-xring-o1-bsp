/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_r3p5p7_dpu_afbc_seed.c - Regression test suite for R3.5.7 Workstream D Defect 1:
 * Versioned atomic /data/vendor/dijun/dpu_afbc.conf seeder & migrator in dijun_data_seed.c.
 *
 * Covers:
 *   - T1: Fresh seed from dpu_afbc_default.conf and fallback dpu_afbc.conf.default (mode 0644,
 *         vpu_afbc=0, seed_version=2, zero leftover .tmp files)
 *   - T2: Legacy unversioned dirty config (vpu_afbc=1 + user overrides/comments/custom keys)
 *         atomically rectified to vpu_afbc=0 + seed_version=2 while preserving unrelated keys;
 *         second run is strictly zero-write (inode + mtime + bytes unchanged)
 *   - T3: Outdated seed_version=1 + duplicate vpu_afbc lines + UTF-8 BOM + CRLF migration
 *   - T4: Up-to-date seed_version>=2 (even with user vpu_afbc=1) is strictly zero-write
 *   - T5: Atomic failure protection (read-only parent dir leaves original intact, zero .tmp)
 *         + Fail-Closed on symlink/directory/oversized file + 0-byte empty file self-heal
 *   - T6: 4-thread concurrent TSan stress test + strict fd_delta == 0 invariant
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define DIJUN_DATA_SEED_UNIT_TEST 1
#include "../src/dijun_data_seed.c"

static int g_pass = 0;
static int g_fail = 0;
static pthread_mutex_t g_chk_mu = PTHREAD_MUTEX_INITIALIZER;

static void chk_impl(int cond, int line, const char *msg)
{
    pthread_mutex_lock(&g_chk_mu);
    if (!cond) {
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, line, msg);
        g_fail++;
    } else {
        g_pass++;
    }
    pthread_mutex_unlock(&g_chk_mu);
}

#define CHK(cond, msg) chk_impl((cond) ? 1 : 0, __LINE__, (msg))

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        if (atoi(de->d_name) == dfd) continue;
        n++;
    }
    closedir(d);
    return n;
}

static void rm_tree_test(const char *path)
{
    DIR *d = opendir(path);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char child[1024];
        if (snprintf(child, sizeof(child), "%s/%s", path, de->d_name) >= (int)sizeof(child)) continue;
        struct stat st;
        if (lstat(child, &st) == 0 && S_ISDIR(st.st_mode)) {
            (void)chmod(child, 0755);
            rm_tree_test(child);
            (void)rmdir(child);
        } else {
            (void)unlink(child);
        }
    }
    closedir(d);
}

static int write_raw(const char *path, const char *data, size_t len)
{
    ensure_parent(path);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -errno;
    size_t off = 0u;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -errno;
        }
        off += (size_t)w;
    }
    close(fd);
    return 0;
}

static int count_tmp_files(const char *dirp)
{
    DIR *d = opendir(dirp);
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strncmp(de->d_name, "dpu_afbc.conf.tmp.", 18u) == 0) {
            cnt++;
        }
    }
    closedir(d);
    return cnt;
}

static int count_active_key(const char *buf, const char *key_name, const char *expect_val)
{
    int cnt = 0;
    size_t ktarget = strlen(key_name);
    const char *s = skip_utf8_bom(buf);
    while (*s) {
        const char *eol = s;
        while (*eol && *eol != '\n' && *eol != '\r') eol++;
        const char *k = NULL, *v = NULL;
        size_t kl = 0u, vl = 0u;
        if (conf_parse_active_line(s, eol, &k, &kl, &v, &vl) == 2 &&
            kl == ktarget && memcmp(k, key_name, ktarget) == 0) {
            if (!expect_val || (vl == strlen(expect_val) && memcmp(v, expect_val, vl) == 0)) {
                cnt++;
            }
        }
        s = eol;
        while (*s == '\n' || *s == '\r') s++;
    }
    return cnt;
}

static void test_t1_fresh_seed(const char *base)
{
    char root1[512], tpl1[512], dst1[512], ddir1[512], buf[4096];
    snprintf(root1, sizeof(root1), "%s/t1a", base);
    snprintf(tpl1, sizeof(tpl1), "%s/vendor/etc/dijun/dpu_afbc_default.conf", root1);
    snprintf(dst1, sizeof(dst1), "%s/data/vendor/dijun/dpu_afbc.conf", root1);
    snprintf(ddir1, sizeof(ddir1), "%s/data/vendor/dijun", root1);
    const char *tpl_txt = "# header comment\nenable=1\nscramble=1\nvpu_afbc=0\nseed_version=2\n";
    CHK(write_raw(tpl1, tpl_txt, strlen(tpl_txt)) == 0, "T1a write template");

    unsigned seeded = 0u, upgraded = 0u;
    CHK(seed_or_migrate_dpu_afbc_conf(root1, &seeded, &upgraded) == 0, "T1a fresh seed rc==0");
    CHK(seeded == 1u && upgraded == 0u, "T1a seeded==1 upgraded==0");

    struct stat st;
    CHK(lstat(dst1, &st) == 0 && S_ISREG(st.st_mode), "T1a dst exists regular");
    CHK((st.st_mode & 0777) == 0644, "T1a dst mode==0644");
    CHK(slurp_bounded(dst1, buf, sizeof(buf)) > 0, "T1a read dst");
    CHK(count_active_key(buf, "vpu_afbc", "0") == 1, "T1a vpu_afbc=0");
    CHK(count_active_key(buf, "seed_version", "2") == 1, "T1a seed_version=2");
    CHK(count_active_key(buf, "enable", "1") == 1, "T1a enable=1");
    CHK(count_active_key(buf, "scramble", "1") == 1, "T1a scramble=1");
    CHK(count_tmp_files(ddir1) == 0, "T1a zero leftover tmp files");

    /* Fallback template name dpu_afbc.conf.default */
    char root2[512], tpl2[512], dst2[512];
    snprintf(root2, sizeof(root2), "%s/t1b", base);
    snprintf(tpl2, sizeof(tpl2), "%s/vendor/etc/dijun/dpu_afbc.conf.default", root2);
    snprintf(dst2, sizeof(dst2), "%s/data/vendor/dijun/dpu_afbc.conf", root2);
    const char *tpl_old_txt = "enable=1\nscramble=1\nvpu_afbc=1\n";
    CHK(write_raw(tpl2, tpl_old_txt, strlen(tpl_old_txt)) == 0, "T1b write fallback template");
    seeded = 0u; upgraded = 0u;
    CHK(seed_or_migrate_dpu_afbc_conf(root2, &seeded, &upgraded) == 0, "T1b fallback seed rc==0");
    CHK(seeded == 1u && upgraded == 0u, "T1b seeded==1 upgraded==0");
    CHK(slurp_bounded(dst2, buf, sizeof(buf)) > 0, "T1b read dst");
    CHK(count_active_key(buf, "vpu_afbc", "0") == 1, "T1b rectified vpu_afbc=0 even from stale tpl");
    CHK(count_active_key(buf, "seed_version", "2") == 1, "T1b injected seed_version=2");

    /* T1c (P2-2 regression): when both legacy dpu_afbc_default.conf (v2) and canonical
     * dpu_afbc.conf.default (v3) exist, target version adopts max (3) and canonical wins. */
    char root3[512], tpl3_leg[512], tpl3_can[512], dst3[512];
    snprintf(root3, sizeof(root3), "%s/t1c", base);
    snprintf(tpl3_leg, sizeof(tpl3_leg), "%s/vendor/etc/dijun/dpu_afbc_default.conf", root3);
    snprintf(tpl3_can, sizeof(tpl3_can), "%s/vendor/etc/dijun/dpu_afbc.conf.default", root3);
    snprintf(dst3, sizeof(dst3), "%s/data/vendor/dijun/dpu_afbc.conf", root3);
    const char *leg_v2 = "enable=1\nscramble=1\nvpu_afbc=0\nseed_version=2\n";
    const char *can_v3 = "enable=1\nscramble=1\nvpu_afbc=0\nseed_version=3\n";
    CHK(write_raw(tpl3_leg, leg_v2, strlen(leg_v2)) == 0, "T1c write legacy v2 template");
    CHK(write_raw(tpl3_can, can_v3, strlen(can_v3)) == 0, "T1c write canonical v3 template");
    seeded = 0u; upgraded = 0u;
    CHK(seed_or_migrate_dpu_afbc_conf(root3, &seeded, &upgraded) == 0, "T1c dual-template seed rc==0");
    CHK(seeded == 1u && upgraded == 0u, "T1c seeded==1 upgraded==0");
    CHK(slurp_bounded(dst3, buf, sizeof(buf)) > 0, "T1c read dst");
    CHK(count_active_key(buf, "seed_version", "3") == 1, "T1c max template seed_version=3 wins over legacy v2");
    CHK(count_active_key(buf, "vpu_afbc", "0") == 1, "T1c vpu_afbc=0");
}

static void test_t2_legacy_dirty_upgrade_and_idempotency(const char *base)
{
    char root[512], dst[512], ddir[512], buf[4096];
    snprintf(root, sizeof(root), "%s/t2", base);
    snprintf(dst, sizeof(dst), "%s/data/vendor/dijun/dpu_afbc.conf", root);
    snprintf(ddir, sizeof(ddir), "%s/data/vendor/dijun", root);

    const char *legacy_dirty =
        "# user custom dpu_afbc note\n"
        "enable=0\n"
        "scramble=0\n"
        "vpu_afbc=1\n"
        "custom_user_knob=abc123\n";
    CHK(write_raw(dst, legacy_dirty, strlen(legacy_dirty)) == 0, "T2 plant legacy dirty conf");

    unsigned seeded = 0u, upgraded = 0u;
    CHK(seed_or_migrate_dpu_afbc_conf(root, &seeded, &upgraded) == 0, "T2 migrate rc==0");
    CHK(seeded == 0u && upgraded == 1u, "T2 seeded==0 upgraded==1");
    CHK(count_tmp_files(ddir) == 0, "T2 zero leftover tmp files");

    CHK(slurp_bounded(dst, buf, sizeof(buf)) > 0, "T2 read migrated conf");
    CHK(count_active_key(buf, "vpu_afbc", "0") == 1, "T2 vpu_afbc rectified to 0");
    CHK(count_active_key(buf, "vpu_afbc", NULL) == 1, "T2 exactly one vpu_afbc line");
    CHK(count_active_key(buf, "seed_version", "2") == 1, "T2 seed_version=2 added");
    CHK(count_active_key(buf, "enable", "0") == 1, "T2 preserved user enable=0");
    CHK(count_active_key(buf, "scramble", "0") == 1, "T2 preserved user scramble=0");
    CHK(count_active_key(buf, "custom_user_knob", "abc123") == 1, "T2 preserved custom user key");
    CHK(memcmp(buf, "# user custom dpu_afbc note\n", 28u) == 0, "T2 preserved leading comment");

    /* Strict zero-write idempotency check: inode and mtime MUST NOT change */
    struct stat st1, st2;
    CHK(lstat(dst, &st1) == 0, "T2 lstat before 2nd run");
    struct timespec past[2] = { { 1700000000, 123456000 }, { 1700000000, 123456000 } };
    CHK(utimensat(AT_FDCWD, dst, past, AT_SYMLINK_NOFOLLOW) == 0, "T2 set sentinel mtime");
    CHK(lstat(dst, &st1) == 0, "T2 lstat after utimensat");

    seeded = 0u; upgraded = 0u;
    CHK(seed_or_migrate_dpu_afbc_conf(root, &seeded, &upgraded) == 0, "T2 2nd run rc==0");
    CHK(seeded == 0u && upgraded == 0u, "T2 2nd run zero upgrades");
    CHK(lstat(dst, &st2) == 0, "T2 lstat after 2nd run");
    CHK(st1.st_ino == st2.st_ino, "T2 2nd run preserved inode");
    CHK(st1.st_mtim.tv_sec == st2.st_mtim.tv_sec && st1.st_mtim.tv_nsec == st2.st_mtim.tv_nsec,
        "T2 2nd run strictly zero writes (mtime unchanged)");
}

static void test_t3_v1_bom_crlf_dedup(const char *base)
{
    char root[512], dst[512], buf[4096];
    snprintf(root, sizeof(root), "%s/t3", base);
    snprintf(dst, sizeof(dst), "%s/data/vendor/dijun/dpu_afbc.conf", root);

    const char *v1_messy =
        "\xEF\xBB\xBF"
        "seed_version=1\r\n"
        "enable = 1\r\n"
        "vpu_afbc = 1 # legacy enabled\r\n"
        "vpu_afbc=1\r\n"
        "seed_version=0\r\n"
        "keep_me=yes\r\n";
    CHK(write_raw(dst, v1_messy, strlen(v1_messy)) == 0, "T3 plant messy v1 conf");

    unsigned seeded = 0u, upgraded = 0u;
    CHK(seed_or_migrate_dpu_afbc_conf(root, &seeded, &upgraded) == 0, "T3 migrate rc==0");
    CHK(seeded == 0u && upgraded == 1u, "T3 upgraded==1");
    CHK(slurp_bounded(dst, buf, sizeof(buf)) > 0, "T3 read migrated conf");
    CHK(count_active_key(buf, "vpu_afbc", "0") == 1, "T3 vpu_afbc=0");
    CHK(count_active_key(buf, "vpu_afbc", NULL) == 1, "T3 duplicate vpu_afbc deduplicated");
    CHK(count_active_key(buf, "seed_version", "2") == 1, "T3 seed_version upgraded to 2");
    CHK(count_active_key(buf, "seed_version", NULL) == 1, "T3 duplicate seed_version deduplicated");
    CHK(count_active_key(buf, "keep_me", "yes") == 1, "T3 unrelated key preserved");
}

static void test_t4_current_version_respects_user_and_zero_writes(const char *base)
{
    char root[512], dst[512], buf[4096];
    snprintf(root, sizeof(root), "%s/t4", base);
    snprintf(dst, sizeof(dst), "%s/data/vendor/dijun/dpu_afbc.conf", root);

    const char *v2_user =
        "enable=1\n"
        "scramble=0\n"
        "vpu_afbc=1\n"
        "seed_version=2\n";
    CHK(write_raw(dst, v2_user, strlen(v2_user)) == 0, "T4 plant v2 user override");
    struct timespec past[2] = { { 1700001234, 654321000 }, { 1700001234, 654321000 } };
    CHK(utimensat(AT_FDCWD, dst, past, AT_SYMLINK_NOFOLLOW) == 0, "T4 set sentinel mtime");
    struct stat st1, st2;
    CHK(lstat(dst, &st1) == 0, "T4 lstat before");

    unsigned seeded = 0u, upgraded = 0u;
    CHK(seed_or_migrate_dpu_afbc_conf(root, &seeded, &upgraded) == 0, "T4 rc==0");
    CHK(seeded == 0u && upgraded == 0u, "T4 zero write counts");
    CHK(lstat(dst, &st2) == 0, "T4 lstat after");
    CHK(st1.st_ino == st2.st_ino && st1.st_mtim.tv_sec == st2.st_mtim.tv_sec &&
        st1.st_mtim.tv_nsec == st2.st_mtim.tv_nsec,
        "T4 zero writes on current version");
    CHK(slurp_bounded(dst, buf, sizeof(buf)) > 0 && strcmp(buf, v2_user) == 0,
        "T4 explicit v2 user vpu_afbc=1 preserved byte-for-byte");
}

static void test_t5_atomic_failure_and_security_guards(const char *base)
{
    /* 5a: Read-only directory simulates atomic temp creation failure -> original preserved intact */
    char root_ro[512], ddir_ro[512], dst_ro[512], buf[4096];
    snprintf(root_ro, sizeof(root_ro), "%s/t5_ro", base);
    snprintf(ddir_ro, sizeof(ddir_ro), "%s/data/vendor/dijun", root_ro);
    snprintf(dst_ro, sizeof(dst_ro), "%s/dpu_afbc.conf", ddir_ro);
    const char *orig = "enable=1\nvpu_afbc=1\n";
    CHK(write_raw(dst_ro, orig, strlen(orig)) == 0, "T5a plant orig conf");
    if (geteuid() != 0) {
        CHK(chmod(ddir_ro, 0555) == 0, "T5a chmod 0555 parent dir");
        unsigned seeded = 0u, upgraded = 0u;
        int rc = seed_or_migrate_dpu_afbc_conf(root_ro, &seeded, &upgraded);
        CHK(rc < 0, "T5a read-only parent dir fails atomically");
        CHK(seeded == 0u && upgraded == 0u, "T5a failed write does not increment counters");
        CHK(slurp_bounded(dst_ro, buf, sizeof(buf)) > 0 && strcmp(buf, orig) == 0,
            "T5a original file intact byte-for-byte on atomic failure");
        CHK(count_tmp_files(ddir_ro) == 0, "T5a zero leftover tmp files");
        CHK(chmod(ddir_ro, 0755) == 0, "T5a restore dir mode");
    }

    /* 5b: Symlink destination rejected Fail-Closed */
    char root_sl[512], dst_sl[512], victim[512];
    snprintf(root_sl, sizeof(root_sl), "%s/t5_sym", base);
    snprintf(dst_sl, sizeof(dst_sl), "%s/data/vendor/dijun/dpu_afbc.conf", root_sl);
    snprintf(victim, sizeof(victim), "%s/victim.txt", root_sl);
    CHK(write_raw(victim, "DO_NOT_TOUCH\n", 13u) == 0, "T5b plant victim");
    ensure_parent(dst_sl);
    CHK(symlink(victim, dst_sl) == 0, "T5b plant symlink");
    unsigned seeded = 0u, upgraded = 0u;
    CHK(seed_or_migrate_dpu_afbc_conf(root_sl, &seeded, &upgraded) == -EPERM, "T5b symlink rejected -EPERM");
    CHK(slurp_bounded(victim, buf, sizeof(buf)) > 0 && strcmp(buf, "DO_NOT_TOUCH\n") == 0,
        "T5b symlink victim untouched");

    /* 5c: 0-byte empty file self-heals cleanly */
    char root_z[512], dst_z[512];
    snprintf(root_z, sizeof(root_z), "%s/t5_zero", base);
    snprintf(dst_z, sizeof(dst_z), "%s/data/vendor/dijun/dpu_afbc.conf", root_z);
    CHK(write_raw(dst_z, "", 0u) == 0, "T5c plant 0-byte file");
    seeded = 0u; upgraded = 0u;
    CHK(seed_or_migrate_dpu_afbc_conf(root_z, &seeded, &upgraded) == 0, "T5c 0-byte heals rc==0");
    CHK(seeded == 1u && upgraded == 0u, "T5c 0-byte counted as seeded");
    CHK(slurp_bounded(dst_z, buf, sizeof(buf)) > 0 &&
        count_active_key(buf, "vpu_afbc", "0") == 1 &&
        count_active_key(buf, "seed_version", "2") == 1,
        "T5c 0-byte healed with vpu_afbc=0 and seed_version=2");

    /* 5d: Oversized file fails closed without truncating */
    char root_big[512], dst_big[512];
    snprintf(root_big, sizeof(root_big), "%s/t5_big", base);
    snprintf(dst_big, sizeof(dst_big), "%s/data/vendor/dijun/dpu_afbc.conf", root_big);
    char big[4096];
    memset(big, '#', sizeof(big));
    big[sizeof(big) - 1u] = '\n';
    CHK(write_raw(dst_big, big, sizeof(big)) == 0, "T5d plant oversized file");
    seeded = 0u; upgraded = 0u;
    CHK(seed_or_migrate_dpu_afbc_conf(root_big, &seeded, &upgraded) == -EFBIG, "T5d oversized -> -EFBIG");
    struct stat bst;
    CHK(lstat(dst_big, &bst) == 0 && bst.st_size == (off_t)sizeof(big), "T5d oversized file untouched");
}

struct stress_arg {
    char root[512];
    int tid;
};

static void *stress_worker(void *vp)
{
    struct stress_arg *a = (struct stress_arg *)vp;
    char dst[560], buf[4096];
    snprintf(dst, sizeof(dst), "%s/data/vendor/dijun/dpu_afbc.conf", a->root);
    for (int iter = 0; iter < 16; iter++) {
        char legacy[128];
        snprintf(legacy, sizeof(legacy), "enable=%d\nvpu_afbc=1\nworker=%d\n", iter & 1, a->tid);
        CHK(write_raw(dst, legacy, strlen(legacy)) == 0, "T6 plant iter");
        unsigned s = 0u, u = 0u;
        CHK(seed_or_migrate_dpu_afbc_conf(a->root, &s, &u) == 0, "T6 migrate rc==0");
        CHK(u == 1u, "T6 migrated once");
        s = 0u; u = 0u;
        CHK(seed_or_migrate_dpu_afbc_conf(a->root, &s, &u) == 0, "T6 idempotent rc==0");
        CHK(s == 0u && u == 0u, "T6 zero-write 2nd pass");
        CHK(slurp_bounded(dst, buf, sizeof(buf)) > 0 &&
            count_active_key(buf, "vpu_afbc", "0") == 1 &&
            count_active_key(buf, "seed_version", "2") == 1,
            "T6 content verified");
    }
    return NULL;
}

static void test_t6_concurrent_stress(const char *base)
{
    pthread_t th[4];
    struct stress_arg args[4];
    for (int i = 0; i < 4; i++) {
        memset(&args[i], 0, sizeof(args[i]));
        snprintf(args[i].root, sizeof(args[i].root), "%s/t6_w%d", base, i);
        args[i].tid = i;
        CHK(pthread_create(&th[i], NULL, stress_worker, &args[i]) == 0, "T6 spawn worker");
    }
    for (int i = 0; i < 4; i++) {
        pthread_join(th[i], NULL);
    }
}

int main(void)
{
    const char *env_tmp = getenv("DIJUN_TEST_TMPDIR");
    char tmpl[512];
    if (env_tmp && env_tmp[0]) {
        mkdir_p_safe(env_tmp, 0755);
        snprintf(tmpl, sizeof(tmpl), "%s/afbc_seed_XXXXXX", env_tmp);
    } else {
        snprintf(tmpl, sizeof(tmpl), ".afbc_seed_test_XXXXXX");
    }
    char *td = mkdtemp(tmpl);
    if (!td) {
        fprintf(stderr, "mkdtemp failed: %s\n", strerror(errno));
        return 1;
    }

    int fd_before = count_open_fds();
    test_t1_fresh_seed(td);
    test_t2_legacy_dirty_upgrade_and_idempotency(td);
    test_t3_v1_bom_crlf_dedup(td);
    test_t4_current_version_respects_user_and_zero_writes(td);
    test_t5_atomic_failure_and_security_guards(td);
    test_t6_concurrent_stress(td);
    int fd_after = count_open_fds();

    CHK(fd_before >= 0 && fd_after == fd_before, "fd_delta == 0");

    rm_tree_test(td);
    (void)rmdir(td);

    printf("TEST_R3P5P7_DPU_AFBC_SEED: pass=%d fail=%d fd_before=%d fd_after=%d fd_delta=%d\n",
           g_pass, g_fail, fd_before, fd_after, fd_after - fd_before);
    return (g_fail == 0) ? 0 : 1;
}
