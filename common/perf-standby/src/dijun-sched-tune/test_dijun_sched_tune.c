/* SPDX-License-Identifier: Apache-2.0 */
/* Host unit test for dijun-sched-tune (M4-P0-4: zero /data/local/tmp, state in data/vendor/dijun). */
#define _GNU_SOURCE
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static void mkdir_p(const char *path)
{
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    (void)mkdir(tmp, 0755);
}

static void write_f(const char *root, const char *rel, const char *val)
{
    char full[512];
    snprintf(full, sizeof(full), "%s/%s", root, rel);
    char dir[512];
    snprintf(dir, sizeof(dir), "%s", full);
    char *sl = strrchr(dir, '/');
    if (sl) {
        *sl = '\0';
        mkdir_p(dir);
    }
    FILE *fp = fopen(full, "wb");
    assert(fp != NULL);
    fputs(val, fp);
    fclose(fp);
}

static int run_exe(const char *exe, const char *a1, const char *a2, const char *a3, const char *a4, const char *a5)
{
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        const char *argv[7] = { exe, a1, a2, a3, a4, a5, NULL };
        execv(exe, (char *const *)argv);
        _exit(127);
    }
    int st = 0;
    assert(waitpid(pid, &st, 0) == pid);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static void rm_tree(const char *path)
{
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
                char sub[1024];
                snprintf(sub, sizeof(sub), "%s/%s", path, de->d_name);
                rm_tree(sub);
            }
            closedir(d);
        }
        (void)rmdir(path);
    } else {
        (void)unlink(path);
    }
}

int main(int argc, char **argv)
{
    assert(argc >= 2);
    const char *bin = argv[1];
    const char *base_tmp = getenv("DIJUN_TEST_TMPDIR");
    char tdir[256];
    if (base_tmp && base_tmp[0]) {
        snprintf(tdir, sizeof(tdir), "%s/sched_tune_ut_XXXXXX", base_tmp);
    } else {
        snprintf(tdir, sizeof(tdir), ".sched_tune_ut_XXXXXX");
    }
    assert(mkdtemp(tdir) != NULL);

    write_f(tdir, "sys/devices/system/cpu/online", "0-9\n");
    write_f(tdir, "dev/cpuset/cgroup.clone_children", "0\n");
    write_f(tdir, "dev/cpuset/cpus", "0-9\n");
    write_f(tdir, "dev/cpuset/mems", "0\n");
    static const char *const cs[] = {
        "foreground", "background", "top-app", "system-background", "key-background",
        "graphic", "graphic-high", "graphic-normal", "boost", "self-render", "vip"
    };
    for (size_t i = 0; i < sizeof(cs)/sizeof(cs[0]); i++) {
        char rel[128];
        snprintf(rel, sizeof(rel), "dev/cpuset/%s/cpus", cs[i]); write_f(tdir, rel, "0-8\n");
        snprintf(rel, sizeof(rel), "dev/cpuset/%s/mems", cs[i]); write_f(tdir, rel, "0\n");
        snprintf(rel, sizeof(rel), "dev/cpuset/%s/cgroup.procs", cs[i]); write_f(tdir, rel, "");
        snprintf(rel, sizeof(rel), "dev/cpuset/%s/tasks", cs[i]); write_f(tdir, rel, "");
    }
    static const char *const cc[] = {
        "foreground", "background", "top-app", "system-background", "key-background",
        "graphic", "graphic-high", "graphic-normal", "boost", "self-render"
    };
    for (size_t i = 0; i < sizeof(cc)/sizeof(cc[0]); i++) {
        char rel[128];
        snprintf(rel, sizeof(rel), "dev/cpuctl/%s/cpu.uclamp.min", cc[i]); write_f(tdir, rel, "0\n");
        snprintf(rel, sizeof(rel), "dev/cpuctl/%s/cpu.uclamp.max", cc[i]); write_f(tdir, rel, "100\n");
        snprintf(rel, sizeof(rel), "dev/cpuctl/%s/cgroup.procs", cc[i]); write_f(tdir, rel, "");
        snprintf(rel, sizeof(rel), "dev/cpuctl/%s/tasks", cc[i]); write_f(tdir, rel, "");
    }
    static const char *const pols[] = { "policy0", "policy2", "policy4", "policy8" };
    for (size_t i = 0; i < sizeof(pols)/sizeof(pols[0]); i++) {
        char rel[128];
        snprintf(rel, sizeof(rel), "sys/devices/system/cpu/cpufreq/%s/scaling_min_freq", pols[i]); write_f(tdir, rel, "300000\n");
        snprintf(rel, sizeof(rel), "sys/devices/system/cpu/cpufreq/%s/scaling_max_freq", pols[i]); write_f(tdir, rel, "1795200\n");
        snprintf(rel, sizeof(rel), "sys/devices/system/cpu/cpufreq/%s/scaling_governor", pols[i]); write_f(tdir, rel, "xres\n");
    }

    /* 1. Default --apply writes state into data/vendor/dijun/dijun_sched_tune.state and NEVER touches data/local/tmp! */
    assert(run_exe(bin, "--sysroot", tdir, "--apply", NULL, NULL) == 0);
    char state_ok[512], state_bad[512], local_tmp_dir[512];
    snprintf(state_ok, sizeof(state_ok), "%s/data/vendor/dijun/dijun_sched_tune.state", tdir);
    snprintf(state_bad, sizeof(state_bad), "%s/data/local/tmp/dijun_sched_tune.state", tdir);
    snprintf(local_tmp_dir, sizeof(local_tmp_dir), "%s/data/local/tmp", tdir);
    struct stat st;
    assert(lstat(state_ok, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0);
    assert(lstat(state_bad, &st) != 0);
    assert(lstat(local_tmp_dir, &st) != 0);

    /* 2. Explicitly requesting --state-rel data/local/tmp/... or sibling prefix data/vendor/dijun_evil/... MUST be rejected */
    assert(run_exe(bin, "--sysroot", tdir, "--state-rel", "data/local/tmp/evil.state", "--apply") == 0);
    char evil_p[512], sib_p[512], sib_dir[512];
    snprintf(evil_p, sizeof(evil_p), "%s/data/local/tmp/evil.state", tdir);
    snprintf(sib_p, sizeof(sib_p), "%s/data/vendor/dijun_evil/pwn.state", tdir);
    snprintf(sib_dir, sizeof(sib_dir), "%s/data/vendor/dijun_evil", tdir);
    assert(lstat(evil_p, &st) != 0);
    assert(lstat(local_tmp_dir, &st) != 0);
    assert(run_exe(bin, "--sysroot", tdir, "--state-rel", "data/vendor/dijun_evil/pwn.state", "--apply") == 0);
    assert(lstat(sib_p, &st) != 0);
    assert(lstat(sib_dir, &st) != 0);

    /* 3. --restore cleans up snapshot and succeeds */
    assert(run_exe(bin, "--sysroot", tdir, "--restore", NULL, NULL) == 0);
    assert(lstat(state_ok, &st) != 0);

    /* 3b. Symlink planted at state.tmp MUST NOT be followed/overwritten */
    char tmp_link[512], decoy[512];
    snprintf(tmp_link, sizeof(tmp_link), "%s/data/vendor/dijun/dijun_sched_tune.state.tmp", tdir);
    snprintf(decoy, sizeof(decoy), "%s/decoy.txt", tdir);
    write_f(tdir, "decoy.txt", "INTACT\n");
    assert(symlink(decoy, tmp_link) == 0);
    assert(run_exe(bin, "--sysroot", tdir, "--apply", NULL, NULL) == 0);
    FILE *dfp = fopen(decoy, "rb");
    assert(dfp != NULL);
    char dbuf[32] = {0};
    assert(fread(dbuf, 1, sizeof(dbuf) - 1, dfp) > 0 && strcmp(dbuf, "INTACT\n") == 0);
    fclose(dfp);
    assert(lstat(state_ok, &st) != 0);
    assert(unlink(tmp_link) == 0);
    assert(run_exe(bin, "--sysroot", tdir, "--apply", NULL, NULL) == 0);
    assert(lstat(state_ok, &st) == 0);
    assert(run_exe(bin, "--sysroot", tdir, "--restore", NULL, NULL) == 0);

    /* 4. --status succeeds */
    assert(run_exe(bin, "--sysroot", tdir, "--status", NULL, NULL) == 0);

    /* 5. P0-C DAC ownership regression: default --apply MUST use uid=1096 (ressched) gid=1000 (system)
     * so dijun_xring_thermd (uid=1000 gid=1000) keeps group-write on policy{0,2,4,8}! */
    {
        int pfd[2];
        assert(pipe(pfd) == 0);
        pid_t pid = fork();
        assert(pid >= 0);
        if (pid == 0) {
            close(pfd[0]);
            (void)dup2(pfd[1], STDOUT_FILENO);
            close(pfd[1]);
            const char *av[6] = { bin, "--sysroot", tdir, "--dry-run", "--apply", NULL };
            execv(bin, (char *const *)av);
            _exit(127);
        }
        close(pfd[1]);
        char outbuf[32768];
        size_t total = 0;
        char sink[1024];
        ssize_t r;
        while ((r = read(pfd[0], sink, sizeof(sink))) > 0) {
            size_t avail = sizeof(outbuf) - 1 - total;
            if (avail > 0) {
                size_t copy_n = ((size_t)r < avail) ? (size_t)r : avail;
                memcpy(outbuf + total, sink, copy_n);
                total += copy_n;
            }
        }
        outbuf[total] = '\0';
        close(pfd[0]);
        int st_out = 0;
        assert(waitpid(pid, &st_out, 0) == pid && WIFEXITED(st_out) && WEXITSTATUS(st_out) == 0);
        assert(strstr(outbuf, "uid=1096 gid=1000") != NULL);
    }

    rm_tree(tdir);
    printf("M4_P0_4_SCHED_TUNE_HOST_TEST=PASS\n");
    return 0;
}
