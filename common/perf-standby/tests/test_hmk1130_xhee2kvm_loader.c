/* SPDX-License-Identifier: Apache-2.0
 * test_hmk1130_xhee2kvm_loader.c - Host C11 dual-mode (-O2 & ASan+UBSan)
 * unit & CLI security boundary test suite for HMK1130-B1:
 *   - 3 new HMOS modules (dijun_hmos_code_decrypt, dijun_hmos_ucollection,
 *     dijun_hmos_dubai) in k_stage2_mods[]
 *   - Permanent AUTOLOAD=0 enforcement for xhee2kvm across k_stage2_mods[] &
 *     k_late_otg_mods[] in run_blacklist_selftest()
 *   - Dedicated on-demand --xhee2kvm-load & --xhee2kvm-unload handlers:
 *     hardcoded xhee2kvm.ko path, O_NOFOLLOW/fstat/ELF checks, fixed safe params
 *     "devname=xhee_kvm max_vcpus=1", idempotency, honest error propagation,
 *     zero traversal / arbitrary module rejection, and zero FD leak.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define DIJUN_KMOD_LOADER_UNIT_TEST 1
#include "../src/dijun_kmod_loader.c"

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        if (atoi(de->d_name) == dfd) continue;
        n++;
    }
    closedir(d);
    return n;
}

static void mkdir_p(const char *path)
{
    char tmp[1024];
    snprintf(tmp, sizeof(tmp), "%s", path);
    size_t len = strlen(tmp);
    while (len > 1u && tmp[len - 1u] == '/') tmp[--len] = '\0';
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    (void)mkdir(tmp, 0755);
}

static void write_bytes_at(const char *root, const char *rel, const void *data, size_t len, mode_t mode)
{
    char full[1024];
    bool ok = kmod_join_sysroot_checked(full, sizeof(full), root, rel);
    assert(ok);
    char parent[1024];
    snprintf(parent, sizeof(parent), "%s", full);
    char *sl = strrchr(parent, '/');
    if (sl && sl != parent) {
        *sl = '\0';
        mkdir_p(parent);
    }
    int fd = open(full, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    assert(fd >= 0);
    if (len > 0u) {
        ssize_t w = write(fd, data, len);
        assert(w == (ssize_t)len);
    }
    close(fd);
}

static void cleanup_tree(const char *path)
{
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
                char child[1024];
                int n = snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
                if (n > 0 && (size_t)n < sizeof(child)) {
                    cleanup_tree(child);
                }
            }
            closedir(d);
        }
        (void)rmdir(path);
    } else {
        (void)unlink(path);
    }
}

static void make_scratch_dir(char *out, size_t cap)
{
    const char *base = getenv("TMPDIR");
    char fallback[512];
    if (!base || !base[0]) {
        const char *home = getenv("HOME");
        assert(home && home[0]);
        int n = snprintf(fallback, sizeof(fallback), "%s/.cache/paeonia-tmp/hmk1130-b1-build", home);
        assert(n > 0 && (size_t)n < sizeof(fallback));
        mkdir_p(fallback);
        base = fallback;
    } else {
        mkdir_p(base);
    }
    int tn = snprintf(out, cap, "%s/xhee2kvm-test-XXXXXX", base);
    assert(tn > 0 && (size_t)tn < cap);
    char *res = mkdtemp(out);
    assert(res != NULL);
}

struct finit_spy {
    int calls;
    long ret_rc;
    int ret_errno;
    off_t fd_offset_at_call;
    char last_path[512];
    char last_mod[128];
    char last_params[256];
};

static long spy_finit_cb(int fd, const char *ko_path, const char *mod_name,
                         const char *params, void *ud)
{
    struct finit_spy *s = (struct finit_spy *)ud;
    s->calls++;
    s->fd_offset_at_call = lseek(fd, 0, SEEK_CUR);
    snprintf(s->last_path, sizeof(s->last_path), "%s", ko_path ? ko_path : "");
    snprintf(s->last_mod, sizeof(s->last_mod), "%s", mod_name ? mod_name : "");
    snprintf(s->last_params, sizeof(s->last_params), "%s", params ? params : "");
    if (s->ret_rc < 0) {
        errno = s->ret_errno;
        return -1;
    }
    return s->ret_rc;
}

struct delete_spy {
    int calls;
    long ret_rc;
    int ret_errno;
    char last_mod[128];
    unsigned int last_flags;
};

static long spy_delete_cb(const char *mod_name, unsigned int flags, void *ud)
{
    struct delete_spy *s = (struct delete_spy *)ud;
    s->calls++;
    snprintf(s->last_mod, sizeof(s->last_mod), "%s", mod_name ? mod_name : "");
    s->last_flags = flags;
    if (s->ret_rc < 0) {
        errno = s->ret_errno;
        return -1;
    }
    return s->ret_rc;
}

struct param_spy {
    int calls;
    int ret_rc;
    char last_sock[512];
    char last_key[128];
    char last_val[128];
};

static int spy_param_cb(const char *sockpath, const char *key, const char *val, void *ud)
{
    struct param_spy *s = (struct param_spy *)ud;
    s->calls++;
    snprintf(s->last_sock, sizeof(s->last_sock), "%s", sockpath ? sockpath : "");
    snprintf(s->last_key, sizeof(s->last_key), "%s", key ? key : "");
    snprintf(s->last_val, sizeof(s->last_val), "%s", val ? val : "");
    return s->ret_rc;
}

static void test_01_wave0_3ko_and_xhee2kvm_ban(void)
{
    assert(run_blacklist_selftest() == 0);
    assert(kmod_find_stage2_wave("dijun_hmos_code_decrypt") == 0);
    assert(kmod_find_stage2_wave("dijun_hmos_ucollection") == 0);
    assert(kmod_find_stage2_wave("dijun_hmos_dubai") == 0);
    assert(kmod_find_stage2_wave("xhee2kvm") == -1);
    assert(kmod_find_stage2_wave("xhee2kvm.ko") == -1);

    const size_t nlate = sizeof(k_late_otg_mods) / sizeof(k_late_otg_mods[0]);
    for (size_t i = 0; i < nlate; i++) {
        assert(strcmp(k_late_otg_mods[i].mod_name, "xhee2kvm") != 0);
        assert(strcmp(k_late_otg_mods[i].ko_file, "xhee2kvm.ko") != 0);
    }
    printf("  [PASS] test_01_wave0_3ko_and_xhee2kvm_ban\n");
}

static void test_02_path_hardening_and_traversal_reject(void)
{
    char out[512];
    assert(kmod_build_xhee2kvm_path("/", "", out, sizeof(out)));
    assert(strcmp(out, "/vendor_dlkm/lib/modules/xhee2kvm.ko") == 0);

    assert(kmod_build_xhee2kvm_path("/mock/root", "", out, sizeof(out)));
    assert(strcmp(out, "/mock/root/vendor_dlkm/lib/modules/xhee2kvm.ko") == 0);

    assert(kmod_build_xhee2kvm_path("/", "/custom/mod/dir/", out, sizeof(out)));
    assert(strcmp(out, "/custom/mod/dir/xhee2kvm.ko") == 0);

    /* Reject traversal, relative mod-dir, relative sysroot (P1-3), control chars */
    assert(!kmod_build_xhee2kvm_path("/", "/vendor_dlkm/../data/local/tmp", out, sizeof(out)));
    assert(!kmod_build_xhee2kvm_path("/", "relative/dir", out, sizeof(out)));
    assert(!kmod_build_xhee2kvm_path("relative/sysroot", "", out, sizeof(out)));
    assert(!kmod_build_xhee2kvm_path("rel", "/vendor_dlkm/lib/modules", out, sizeof(out)));
    assert(!kmod_build_xhee2kvm_path("/mock/../escape", "", out, sizeof(out)));
    assert(!kmod_build_xhee2kvm_path("/", "/good/dir\n/evil", out, sizeof(out)));
    assert(!kmod_build_xhee2kvm_path("/a/..", "", out, sizeof(out)));
    assert(!kmod_build_xhee2kvm_path("/", "..", out, sizeof(out)));

    /* Empty sysroot allowed as "/" */
    assert(kmod_build_xhee2kvm_path("", "", out, sizeof(out)));
    assert(strcmp(out, "/vendor_dlkm/lib/modules/xhee2kvm.ko") == 0);

    /* Dotted directory names that are NOT ".." remain allowed */
    assert(kmod_build_xhee2kvm_path("/", "/opt/ver6.18.70/mods", out, sizeof(out)));
    assert(strcmp(out, "/opt/ver6.18.70/mods/xhee2kvm.ko") == 0);

    struct param_spy pspy;
    memset(&pspy, 0, sizeof(pspy));
    kmod_set_test_param_set_hook(spy_param_cb, &pspy);
    assert(kmod_xhee2kvm_load("/", "/vendor_dlkm/../evil", false) == 2);
    assert(pspy.calls == 1 && strcmp(pspy.last_val, "fail") == 0);
    assert(kmod_xhee2kvm_load("/", "relative/path", false) == 2);
    assert(pspy.calls == 2 && strcmp(pspy.last_val, "fail") == 0);
    assert(kmod_xhee2kvm_load("relative/sysroot", "", false) == 2);
    assert(pspy.calls == 2); /* unsafe sysroot must NOT emit param IPC */
    assert(kmod_xhee2kvm_unload("/bad/../sysroot", false) == 2);
    assert(kmod_xhee2kvm_unload("relative/sysroot", false) == 2);
    assert(pspy.calls == 2);
    kmod_set_test_param_set_hook(NULL, NULL);
    printf("  [PASS] test_02_path_hardening_and_traversal_reject\n");
}

static void test_03_xhee2kvm_load_positive_and_idempotent(const char *root)
{
    static const unsigned char kElfStub[16] = {
        0x7fu, 'E', 'L', 'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0
    };
    write_bytes_at(root, "/proc/modules", "dijun_hmos_dubai 16384 0 - Live 0x0\n", 36, 0644);
    write_bytes_at(root, "/vendor_dlkm/lib/modules/xhee2kvm.ko", kElfStub, sizeof(kElfStub), 0644);

    struct finit_spy spy;
    struct param_spy pspy;
    memset(&spy, 0, sizeof(spy));
    memset(&pspy, 0, sizeof(pspy));
    spy.ret_rc = 0;
    kmod_set_test_finit_hook(spy_finit_cb, &spy);
    kmod_set_test_param_set_hook(spy_param_cb, &pspy);

    /* Normal load via default sysroot path -> reports op_rc="ok" */
    assert(kmod_xhee2kvm_load(root, "", false) == 0);
    assert(spy.calls == 1);
    assert(strcmp(spy.last_mod, "xhee2kvm") == 0);
    assert(strcmp(spy.last_params, "devname=xhee_kvm max_vcpus=1") == 0);
    assert(spy.fd_offset_at_call == 0);
    assert(strstr(spy.last_path, "/vendor_dlkm/lib/modules/xhee2kvm.ko") != NULL);
    assert(pspy.calls == 1);
    assert(strcmp(pspy.last_key, "vendor.dijun.xhee2kvm.op_rc") == 0);
    assert(strcmp(pspy.last_val, "ok") == 0);
    assert(strstr(pspy.last_sock, "/dev/unix/socket/paramservice") != NULL);

    /* Dry-run must NOT call finit_module OR paramservice */
    assert(kmod_xhee2kvm_load(root, "", true) == 0);
    assert(spy.calls == 1);
    assert(pspy.calls == 1);

    /* finit_module returning EEXIST is idempotent rc=0 and reports op_rc="ok" */
    spy.ret_rc = -1;
    spy.ret_errno = EEXIST;
    assert(kmod_xhee2kvm_load(root, "", false) == 0);
    assert(spy.calls == 2);
    assert(pspy.calls == 2 && strcmp(pspy.last_val, "ok") == 0);

    /* Already live in /proc/modules short-circuits idempotently and reports op_rc="ok" */
    write_bytes_at(root, "/proc/modules", "xhee2kvm 32768 0 - Live 0x0\n", 28, 0644);
    assert(kmod_xhee2kvm_load(root, "", false) == 0);
    assert(spy.calls == 2);
    assert(pspy.calls == 3 && strcmp(pspy.last_val, "ok") == 0);

    /* Dry-run on already-live module must NOT call paramservice */
    assert(kmod_xhee2kvm_load(root, "", true) == 0);
    assert(pspy.calls == 3);

    /* Reset /proc/modules; controlled --mod-dir override loads ONLY xhee2kvm.ko */
    write_bytes_at(root, "/proc/modules", "", 0, 0644);
    char alt_dir[768];
    snprintf(alt_dir, sizeof(alt_dir), "%s/alt_mods", root);
    mkdir_p(alt_dir);
    write_bytes_at(root, "/alt_mods/xhee2kvm.ko", kElfStub, sizeof(kElfStub), 0644);
    spy.ret_rc = 0;
    spy.ret_errno = 0;
    assert(kmod_xhee2kvm_load(root, alt_dir, false) == 0);
    assert(spy.calls == 3);
    assert(strstr(spy.last_path, "/alt_mods/xhee2kvm.ko") != NULL);
    assert(strcmp(spy.last_params, "devname=xhee_kvm max_vcpus=1") == 0);
    assert(pspy.calls == 4 && strcmp(pspy.last_val, "ok") == 0);

    kmod_set_test_finit_hook(NULL, NULL);
    kmod_set_test_param_set_hook(NULL, NULL);
    printf("  [PASS] test_03_xhee2kvm_load_positive_and_idempotent\n");
}

static void test_04_xhee2kvm_load_negative_security_checks(const char *root)
{
    static const unsigned char kElfStub[16] = {
        0x7fu, 'E', 'L', 'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0
    };
    write_bytes_at(root, "/proc/modules", "", 0, 0644);

    struct finit_spy spy;
    struct param_spy pspy;
    memset(&spy, 0, sizeof(spy));
    memset(&pspy, 0, sizeof(pspy));
    spy.ret_rc = 0;
    kmod_set_test_finit_hook(spy_finit_cb, &spy);
    kmod_set_test_param_set_hook(spy_param_cb, &pspy);

    /* 1. Missing file -> non-zero, finit_module NOT called, op_rc="fail" */
    char dir_missing[768];
    snprintf(dir_missing, sizeof(dir_missing), "%s/case_missing", root);
    mkdir_p(dir_missing);
    assert(kmod_xhee2kvm_load(root, dir_missing, false) == 1);
    assert(spy.calls == 0);
    assert(pspy.calls == 1 && strcmp(pspy.last_val, "fail") == 0);

    /* 2. Symlink rejected by O_NOFOLLOW -> non-zero, finit_module NOT called, op_rc="fail" */
    char dir_sym[768], real_ko[768], link_ko[768];
    snprintf(dir_sym, sizeof(dir_sym), "%s/case_sym", root);
    mkdir_p(dir_sym);
    write_bytes_at(root, "/case_sym/real.ko", kElfStub, sizeof(kElfStub), 0644);
    snprintf(real_ko, sizeof(real_ko), "%s/case_sym/real.ko", root);
    snprintf(link_ko, sizeof(link_ko), "%s/case_sym/xhee2kvm.ko", root);
    assert(symlink(real_ko, link_ko) == 0);
    assert(kmod_xhee2kvm_load(root, dir_sym, false) == 1);
    assert(spy.calls == 0);
    assert(pspy.calls == 2 && strcmp(pspy.last_val, "fail") == 0);

    /* 3. Directory named xhee2kvm.ko -> rejected by S_ISREG, op_rc="fail" */
    char dir_isdir[768], sub_dir[768];
    snprintf(dir_isdir, sizeof(dir_isdir), "%s/case_isdir", root);
    snprintf(sub_dir, sizeof(sub_dir), "%s/case_isdir/xhee2kvm.ko", root);
    mkdir_p(sub_dir);
    assert(kmod_xhee2kvm_load(root, dir_isdir, false) == 1);
    assert(spy.calls == 0);
    assert(pspy.calls == 3 && strcmp(pspy.last_val, "fail") == 0);

    /* 4. FIFO named xhee2kvm.ko -> non-blocking open + rejected by S_ISREG, op_rc="fail" */
    char dir_fifo[768], fifo_p[768];
    snprintf(dir_fifo, sizeof(dir_fifo), "%s/case_fifo", root);
    mkdir_p(dir_fifo);
    snprintf(fifo_p, sizeof(fifo_p), "%s/case_fifo/xhee2kvm.ko", root);
    assert(mkfifo(fifo_p, 0600) == 0);
    assert(kmod_xhee2kvm_load(root, dir_fifo, false) == 1);
    assert(spy.calls == 0);
    assert(pspy.calls == 4 && strcmp(pspy.last_val, "fail") == 0);

    /* 5. Truncated < 4 bytes -> rejected, op_rc="fail" */
    char dir_short[768];
    snprintf(dir_short, sizeof(dir_short), "%s/case_short", root);
    write_bytes_at(root, "/case_short/xhee2kvm.ko", "\x7f""EL", 3, 0644);
    assert(kmod_xhee2kvm_load(root, dir_short, false) == 1);
    assert(spy.calls == 0);
    assert(pspy.calls == 5 && strcmp(pspy.last_val, "fail") == 0);

    /* 6. Non-ELF payload -> rejected, op_rc="fail" */
    char dir_nonelf[768];
    snprintf(dir_nonelf, sizeof(dir_nonelf), "%s/case_nonelf", root);
    write_bytes_at(root, "/case_nonelf/xhee2kvm.ko", "NOT_AN_ELF_FILE", 15, 0644);
    assert(kmod_xhee2kvm_load(root, dir_nonelf, false) == 1);
    assert(spy.calls == 0);
    assert(pspy.calls == 6 && strcmp(pspy.last_val, "fail") == 0);

    /* 7. finit_module failure (ENOEXEC / EPERM) -> honest non-zero, op_rc="fail" */
    char dir_fail[768];
    snprintf(dir_fail, sizeof(dir_fail), "%s/case_fail", root);
    write_bytes_at(root, "/case_fail/xhee2kvm.ko", kElfStub, sizeof(kElfStub), 0644);
    spy.ret_rc = -1;
    spy.ret_errno = ENOEXEC;
    assert(kmod_xhee2kvm_load(root, dir_fail, false) == 1);
    assert(spy.calls == 1);
    assert(pspy.calls == 7 && strcmp(pspy.last_val, "fail") == 0);

    spy.ret_errno = EPERM;
    assert(kmod_xhee2kvm_load(root, dir_fail, false) == 1);
    assert(spy.calls == 2);
    assert(pspy.calls == 8 && strcmp(pspy.last_val, "fail") == 0);

    kmod_set_test_finit_hook(NULL, NULL);
    kmod_set_test_param_set_hook(NULL, NULL);
    printf("  [PASS] test_04_xhee2kvm_load_negative_security_checks\n");
}

static void test_05_xhee2kvm_unload_semantics(const char *root)
{
    struct delete_spy spy;
    struct param_spy pspy;
    memset(&spy, 0, sizeof(spy));
    memset(&pspy, 0, sizeof(pspy));
    kmod_set_test_delete_hook(spy_delete_cb, &spy);
    kmod_set_test_param_set_hook(spy_param_cb, &pspy);

    /* 1. Normal unload: exact module name "xhee2kvm", flag O_NONBLOCK, op_rc="ok" */
    spy.ret_rc = 0;
    assert(kmod_xhee2kvm_unload(root, false) == 0);
    assert(spy.calls == 1);
    assert(strcmp(spy.last_mod, "xhee2kvm") == 0);
    assert(spy.last_flags == (unsigned int)O_NONBLOCK);
    assert((spy.last_flags & (unsigned int)O_TRUNC) == 0u);
    assert(pspy.calls == 1 && strcmp(pspy.last_val, "ok") == 0);

    /* 2. ENOENT (already unloaded) -> idempotent rc=0, op_rc="ok" */
    spy.ret_rc = -1;
    spy.ret_errno = ENOENT;
    assert(kmod_xhee2kvm_unload(root, false) == 0);
    assert(spy.calls == 2);
    assert(pspy.calls == 2 && strcmp(pspy.last_val, "ok") == 0);

    /* 3. P1-2: EBUSY, EAGAIN, and EWOULDBLOCK all -> rc=1 and op_rc="busy" */
    const int busy_errs[3] = { EBUSY, EAGAIN, EWOULDBLOCK };
    for (int k = 0; k < 3; k++) {
        spy.ret_rc = -1;
        spy.ret_errno = busy_errs[k];
        assert(kmod_xhee2kvm_unload(root, false) == 1);
        assert(spy.calls == 3 + k);
        assert(pspy.calls == 3 + k);
        assert(strcmp(pspy.last_key, "vendor.dijun.xhee2kvm.op_rc") == 0);
        assert(strcmp(pspy.last_val, "busy") == 0);
    }

    /* 4. EPERM -> honest non-zero rc=1, op_rc="fail" */
    spy.ret_rc = -1;
    spy.ret_errno = EPERM;
    assert(kmod_xhee2kvm_unload(root, false) == 1);
    assert(spy.calls == 6);
    assert(pspy.calls == 6 && strcmp(pspy.last_val, "fail") == 0);

    /* 5. Dry-run does not call delete_module OR paramservice (both live and unloaded states) */
    write_bytes_at(root, "/proc/modules", "xhee2kvm 32768 0 - Live 0x0\n", 28, 0644);
    assert(kmod_xhee2kvm_unload(root, true) == 0);
    assert(spy.calls == 6);
    assert(pspy.calls == 6);

    write_bytes_at(root, "/proc/modules", "", 0, 0644);
    assert(kmod_xhee2kvm_unload(root, true) == 0);
    assert(spy.calls == 6);
    assert(pspy.calls == 6);

    kmod_set_test_delete_hook(NULL, NULL);
    kmod_set_test_param_set_hook(NULL, NULL);
    printf("  [PASS] test_05_xhee2kvm_unload_semantics\n");
}

static int run_cli_bin_capture(const char *bin, char *const argv[], char *out, size_t cap)
{
    int pfd[2] = { -1, -1 };
    if (out && cap > 0u) {
        out[0] = '\0';
        assert(pipe(pfd) == 0);
    }
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        if (pfd[1] >= 0) {
            close(pfd[0]);
            (void)dup2(pfd[1], STDOUT_FILENO);
            close(pfd[1]);
        } else {
            int devnull = open("/dev/null", O_WRONLY);
            if (devnull >= 0) {
                (void)dup2(devnull, STDOUT_FILENO);
                close(devnull);
            }
        }
        int devnull_err = open("/dev/null", O_WRONLY);
        if (devnull_err >= 0) {
            (void)dup2(devnull_err, STDERR_FILENO);
            close(devnull_err);
        }
        execv(bin, argv);
        _exit(127);
    }
    if (pfd[1] >= 0) {
        close(pfd[1]);
        size_t pos = 0u;
        while (pos + 1u < cap) {
            ssize_t r = read(pfd[0], out + pos, cap - 1u - pos);
            if (r > 0) {
                pos += (size_t)r;
            } else if (r < 0 && errno == EINTR) {
                continue;
            } else {
                break;
            }
        }
        out[pos] = '\0';
        close(pfd[0]);
    }
    int status = 0;
    pid_t w = waitpid(pid, &status, 0);
    assert(w == pid);
    assert(WIFEXITED(status));
    return WEXITSTATUS(status);
}

static int run_cli_bin(const char *bin, char *const argv[])
{
    return run_cli_bin_capture(bin, argv, NULL, 0u);
}

static void test_06_cli_binary_boundaries(const char *bin, const char *root)
{
    if (!bin || !bin[0]) return;
    static const unsigned char kElfStub[16] = {
        0x7fu, 'E', 'L', 'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0
    };
    write_bytes_at(root, "/proc/modules", "", 0, 0644);
    write_bytes_at(root, "/vendor_dlkm/lib/modules/xhee2kvm.ko", kElfStub, sizeof(kElfStub), 0644);

    char *argv_bl[] = { (char *)bin, "--test-blacklist", NULL };
    assert(run_cli_bin(bin, argv_bl) == 0);

    char *argv_dry_load[] = { (char *)bin, "--sysroot", (char *)root, "--xhee2kvm-load", "--dry-run", NULL };
    assert(run_cli_bin(bin, argv_dry_load) == 0);

    char *argv_dry_unload[] = { (char *)bin, "--sysroot", (char *)root, "--xhee2kvm-unload", "--dry-run", NULL };
    assert(run_cli_bin(bin, argv_dry_unload) == 0);

    /* Reject arbitrary module name positional arg */
    char *argv_arb[] = { (char *)bin, "--xhee2kvm-load", "evil.ko", NULL };
    assert(run_cli_bin(bin, argv_arb) == 2);

    /* Reject mutual exclusion */
    char *argv_both[] = { (char *)bin, "--xhee2kvm-load", "--xhee2kvm-unload", NULL };
    assert(run_cli_bin(bin, argv_both) == 2);

    char *argv_otg[] = { (char *)bin, "--xhee2kvm-load", "--late-otg", NULL };
    assert(run_cli_bin(bin, argv_otg) == 2);

    /* Reject traversal via CLI --mod-dir */
    char *argv_trav[] = { (char *)bin, "--xhee2kvm-load", "--mod-dir", "/vendor_dlkm/../tmp", "--dry-run", NULL };
    assert(run_cli_bin(bin, argv_trav) == 2);

    /* Reject relative --mod-dir */
    char *argv_rel[] = { (char *)bin, "--xhee2kvm-load", "--mod-dir", "relative/dir", "--dry-run", NULL };
    assert(run_cli_bin(bin, argv_rel) == 2);

    /* P1-3: Reject relative --sysroot on both load and unload */
    char *argv_rel_sr_l[] = { (char *)bin, "--sysroot", "relative/sysroot", "--xhee2kvm-load", "--dry-run", NULL };
    assert(run_cli_bin(bin, argv_rel_sr_l) == 2);

    char *argv_rel_sr_u[] = { (char *)bin, "--sysroot", "relative/sysroot", "--xhee2kvm-unload", "--dry-run", NULL };
    assert(run_cli_bin(bin, argv_rel_sr_u) == 2);

    /* P2-2: Reject --mod-dir on --xhee2kvm-unload (illegal, valid, or empty "") */
    char *argv_u_md1[] = { (char *)bin, "--xhee2kvm-unload", "--mod-dir", "/vendor_dlkm/../tmp", "--dry-run", NULL };
    assert(run_cli_bin(bin, argv_u_md1) == 2);

    char *argv_u_md2[] = { (char *)bin, "--xhee2kvm-unload", "--mod-dir", "relative/dir", "--dry-run", NULL };
    assert(run_cli_bin(bin, argv_u_md2) == 2);

    char *argv_u_md3[] = { (char *)bin, "--xhee2kvm-unload", "--mod-dir", "/vendor_dlkm/lib/modules", "--dry-run", NULL };
    assert(run_cli_bin(bin, argv_u_md3) == 2);

    char *argv_u_md4[] = { (char *)bin, "--xhee2kvm-unload", "--mod-dir", "", "--dry-run", NULL };
    assert(run_cli_bin(bin, argv_u_md4) == 2);

    char *argv_u_md5[] = { (char *)bin, "--xhee2kvm-unload", "--mod-dir=", "--dry-run", NULL };
    assert(run_cli_bin(bin, argv_u_md5) == 2);

    /* P2-2: ALREADY_LOADED under --dry-run must print op_rc_ipc=dry_run (never op_rc_ipc=0) */
    write_bytes_at(root, "/proc/modules", "xhee2kvm 32768 0 - Live 0x0\n", 28, 0644);
    char cap_out[512];
    char *argv_live_dry[] = { (char *)bin, "--sysroot", (char *)root, "--xhee2kvm-load", "--dry-run", NULL };
    assert(run_cli_bin_capture(bin, argv_live_dry, cap_out, sizeof(cap_out)) == 0);
    assert(strstr(cap_out, "DIJUN_XHEE2KVM_LOAD=ALREADY_LOADED") != NULL);
    assert(strstr(cap_out, "op_rc_ipc=dry_run") != NULL);
    assert(strstr(cap_out, "op_rc_ipc=0") == NULL);
    write_bytes_at(root, "/proc/modules", "", 0, 0644);

    /* P2-2: Reject --check-mod / --force-load / --test-blacklist mixed with --xhee2kvm-* (both orders) */
    char *argv_mix1[] = { (char *)bin, "--xhee2kvm-load", "--check-mod", "xring_drm", NULL };
    assert(run_cli_bin(bin, argv_mix1) == 2);

    char *argv_mix2[] = { (char *)bin, "--check-mod", "xring_drm", "--xhee2kvm-load", NULL };
    assert(run_cli_bin(bin, argv_mix2) == 2);

    char *argv_mix3[] = { (char *)bin, "--xhee2kvm-unload", "--force-load", "xring_drm", NULL };
    assert(run_cli_bin(bin, argv_mix3) == 2);

    char *argv_mix4[] = { (char *)bin, "--force-load", "xring_drm", "--xhee2kvm-unload", NULL };
    assert(run_cli_bin(bin, argv_mix4) == 2);

    char *argv_mix5[] = { (char *)bin, "--test-blacklist", "--xhee2kvm-load", NULL };
    assert(run_cli_bin(bin, argv_mix5) == 2);

    printf("  [PASS] test_06_cli_binary_boundaries\n");
}

struct mock_param_srv_cfg {
    int listen_fd;
    int drain_count;
    unsigned pre_accept_ms;
    uint32_t reply_ret;
    uint32_t reply_type_override;
    bool use_reply_type_override;
    uint32_t reply_id_delta;
    bool truncate_reply;
    bool hang_after_accept;
    bool fragment_reply_1b;
    ssize_t got_bytes;
    uint8_t raw_req[256];
    char got_key[96];
    char got_val[96];
    uint32_t got_type;
    uint32_t got_size;
    uint32_t got_id;
    uint8_t got_content_type;
    uint8_t got_content_resv;
    uint16_t got_vlen;
};

static void *mock_param_srv_thread(void *arg)
{
    struct mock_param_srv_cfg *cfg = (struct mock_param_srv_cfg *)arg;
    if (cfg->pre_accept_ms > 0u) {
        struct timespec ts;
        ts.tv_sec = (time_t)(cfg->pre_accept_ms / 1000u);
        ts.tv_nsec = (long)((cfg->pre_accept_ms % 1000u) * 1000000u);
        (void)nanosleep(&ts, NULL);
    }
    for (int d = 0; d < cfg->drain_count; d++) {
        int dfd = accept(cfg->listen_fd, NULL, NULL);
        if (dfd >= 0) close(dfd);
    }

    int cfd = accept(cfg->listen_fd, NULL, NULL);
    if (cfd < 0) return NULL;

    size_t got = 0u;
    size_t want = sizeof(cfg->raw_req);
    while (got < want) {
        ssize_t n = recv(cfd, cfg->raw_req + got, want - got, 0);
        if (n > 0) {
            got += (size_t)n;
            if (got >= 8u) {
                uint32_t decl = kmod_get32(cfg->raw_req + 4u);
                if (decl >= (uint32_t)(DIJUN_PARAM_MSG_BASE + DIJUN_PARAM_CONTENT_HDR) &&
                    decl <= (uint32_t)sizeof(cfg->raw_req)) {
                    want = (size_t)decl;
                }
            }
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            break;
        }
    }
    cfg->got_bytes = (ssize_t)got;

    if (cfg->hang_after_accept) {
        /* Block past client's 200ms deadline until client times out and closes fd */
        struct pollfd pfd;
        pfd.fd = cfd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        (void)poll(&pfd, 1, 600);
        close(cfd);
        return NULL;
    }

    if (got >= (DIJUN_PARAM_MSG_BASE + DIJUN_PARAM_CONTENT_HDR)) {
        cfg->got_type = kmod_get32(cfg->raw_req + 0u);
        cfg->got_size = kmod_get32(cfg->raw_req + 4u);
        cfg->got_id = kmod_get32(cfg->raw_req + 8u);
        memcpy(cfg->got_key, cfg->raw_req + 12u, sizeof(cfg->got_key) - 1u);
        cfg->got_key[sizeof(cfg->got_key) - 1u] = '\0';
        cfg->got_content_type = cfg->raw_req[DIJUN_PARAM_MSG_BASE + 0u];
        cfg->got_content_resv = cfg->raw_req[DIJUN_PARAM_MSG_BASE + 1u];
        cfg->got_vlen = (uint16_t)((uint16_t)cfg->raw_req[DIJUN_PARAM_MSG_BASE + 2u] |
                                   ((uint16_t)cfg->raw_req[DIJUN_PARAM_MSG_BASE + 3u] << 8u));
        if (cfg->got_vlen > 0u && cfg->got_vlen < sizeof(cfg->got_val) &&
            (DIJUN_PARAM_MSG_BASE + DIJUN_PARAM_CONTENT_HDR + (size_t)cfg->got_vlen) <= got) {
            memcpy(cfg->got_val,
                   cfg->raw_req + DIJUN_PARAM_MSG_BASE + DIJUN_PARAM_CONTENT_HDR,
                   cfg->got_vlen);
            cfg->got_val[cfg->got_vlen] = '\0';
        }

        uint8_t rsp[DIJUN_PARAM_RESP_MIN];
        memset(rsp, 0, sizeof(rsp));
        uint32_t rsp_type = cfg->use_reply_type_override
            ? cfg->reply_type_override : DIJUN_PARAM_MSG_SET_PARAM;
        kmod_put32(rsp + 0u, rsp_type);
        kmod_put32(rsp + 4u, DIJUN_PARAM_RESP_MIN);
        kmod_put32(rsp + 8u, cfg->got_id + cfg->reply_id_delta);
        kmod_put32(rsp + DIJUN_PARAM_MSG_BASE, cfg->reply_ret);

        if (cfg->truncate_reply) {
            (void)send(cfd, rsp, 16u, MSG_NOSIGNAL);
        } else if (cfg->fragment_reply_1b) {
            for (size_t i = 0; i < sizeof(rsp); i++) {
                ssize_t sw = send(cfd, rsp + i, 1u, MSG_NOSIGNAL);
                if (sw != 1) break;
                if ((i & 15u) == 15u) {
                    struct timespec ts = { 0, 1000000L };
                    (void)nanosleep(&ts, NULL);
                }
            }
        } else {
            (void)send(cfd, rsp, sizeof(rsp), MSG_NOSIGNAL);
        }
    }
    close(cfd);
    return NULL;
}

static void assert_wire_request(const struct mock_param_srv_cfg *cfg,
                                const char *key,
                                const char *val,
                                uint32_t expected_id)
{
    size_t vlen = strlen(val);
    size_t padded_vlen = (vlen + 1u + 3u) & ~3u;
    size_t need = DIJUN_PARAM_MSG_BASE + DIJUN_PARAM_CONTENT_HDR + padded_vlen;
    assert(cfg->got_bytes == (ssize_t)need);
    assert(cfg->got_type == DIJUN_PARAM_MSG_SET_PARAM);
    assert(cfg->got_size == (uint32_t)need);
    assert((cfg->got_size & 3u) == 0u);
    if (expected_id != 0u) {
        assert(cfg->got_id == expected_id);
    }
    assert(strcmp(cfg->got_key, key) == 0);
    assert(cfg->got_content_type == DIJUN_PARAM_CONTENT_VALUE);
    assert(cfg->got_content_resv == 0u);
    assert(cfg->got_vlen == (uint16_t)(vlen + 1u));
    assert(strcmp(cfg->got_val, val) == 0);
    size_t val_off = DIJUN_PARAM_MSG_BASE + DIJUN_PARAM_CONTENT_HDR;
    assert(memcmp(cfg->raw_req + val_off, val, vlen) == 0);
    assert(cfg->raw_req[val_off + vlen] == 0u);
    for (size_t p = val_off + vlen + 1u; p < need; p++) {
        assert(cfg->raw_req[p] == 0u);
    }
}

static int saturate_unix_backlog(const struct sockaddr_un *sa, socklen_t salen,
                                 int *fillers, int max_fillers)
{
    int nfill = 0;
    bool saw_eagain = false;
    for (int k = 0; k < max_fillers; k++) {
        int c = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        assert(c >= 0);
        if (connect(c, (const struct sockaddr *)sa, salen) == 0) {
            fillers[nfill++] = c;
        } else {
            assert(errno == EAGAIN || errno == EWOULDBLOCK);
            close(c);
            saw_eagain = true;
            break;
        }
    }
    assert(saw_eagain && nfill >= 1);
    return nfill;
}

static void test_07_paramservice_uds_wire_protocol(const char *root)
{
    /* Bind a short UDS path inside root (sun_path max 108 bytes) */
    char sock_p[108];
    int sn = snprintf(sock_p, sizeof(sock_p), "%s/ps.sock", root);
    assert(sn > 0 && (size_t)sn < sizeof(sock_p));
    (void)unlink(sock_p);

    int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    assert(lfd >= 0);
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    memcpy(sa.sun_path, sock_p, strlen(sock_p) + 1u);
    assert(bind(lfd, (const struct sockaddr *)&sa, sizeof(sa)) == 0);
    assert(listen(lfd, 4) == 0);

    /* 1. Positive round-trips for ok / busy / fail with full wire-byte assertions */
    const char *vals[3] = { "ok", "busy", "fail" };
    for (size_t i = 0; i < 3u; i++) {
        struct mock_param_srv_cfg cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.listen_fd = lfd;
        cfg.reply_ret = 0u;
        pthread_t th;
        uint32_t mid = (uint32_t)(101u + i);
        assert(pthread_create(&th, NULL, mock_param_srv_thread, &cfg) == 0);
        int rc = kmod_paramservice_set_uds_id(sock_p, DIJUN_XHEE2KVM_OP_RC_PARAM, vals[i], mid);
        assert(pthread_join(th, NULL) == 0);
        assert(rc == 0);
        assert_wire_request(&cfg, DIJUN_XHEE2KVM_OP_RC_PARAM, vals[i], mid);
    }

    /* 2. Adversarial: peer accepts and blocks past 200ms deadline -> -ETIMEDOUT */
    {
        struct mock_param_srv_cfg cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.listen_fd = lfd;
        cfg.hang_after_accept = true;
        pthread_t th;
        assert(pthread_create(&th, NULL, mock_param_srv_thread, &cfg) == 0);
        uint64_t t0 = kmod_monotonic_ms();
        int rc = kmod_paramservice_set_uds_id(sock_p, DIJUN_XHEE2KVM_OP_RC_PARAM, "ok", 201u);
        uint64_t dt = kmod_monotonic_ms() - t0;
        assert(pthread_join(th, NULL) == 0);
        assert(rc == -ETIMEDOUT);
        assert(dt >= 180ULL);
    }

    /* 3a. Adversarial: wrong rsp_id -> -EPROTO */
    {
        struct mock_param_srv_cfg cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.listen_fd = lfd;
        cfg.reply_id_delta = 1u;
        pthread_t th;
        assert(pthread_create(&th, NULL, mock_param_srv_thread, &cfg) == 0);
        int rc = kmod_paramservice_set_uds_id(sock_p, DIJUN_XHEE2KVM_OP_RC_PARAM, "ok", 301u);
        assert(pthread_join(th, NULL) == 0);
        assert(rc == -EPROTO);
    }

    /* 3b. Adversarial: wrong rsp_type -> -EPROTO */
    {
        struct mock_param_srv_cfg cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.listen_fd = lfd;
        cfg.use_reply_type_override = true;
        cfg.reply_type_override = DIJUN_PARAM_MSG_SET_PARAM + 1u;
        pthread_t th;
        assert(pthread_create(&th, NULL, mock_param_srv_thread, &cfg) == 0);
        int rc = kmod_paramservice_set_uds_id(sock_p, DIJUN_XHEE2KVM_OP_RC_PARAM, "ok", 302u);
        assert(pthread_join(th, NULL) == 0);
        assert(rc == -EPROTO);
    }

    /* 3c. Negative: server returns non-zero status -> -EIO */
    {
        struct mock_param_srv_cfg cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.listen_fd = lfd;
        cfg.reply_ret = 107u;
        pthread_t th;
        assert(pthread_create(&th, NULL, mock_param_srv_thread, &cfg) == 0);
        int rc = kmod_paramservice_set_uds(sock_p, DIJUN_XHEE2KVM_OP_RC_PARAM, "fail");
        assert(pthread_join(th, NULL) == 0);
        assert(rc == -EIO);
    }

    /* 3d. Negative: truncated reply -> -EPROTO */
    {
        struct mock_param_srv_cfg cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.listen_fd = lfd;
        cfg.truncate_reply = true;
        pthread_t th;
        assert(pthread_create(&th, NULL, mock_param_srv_thread, &cfg) == 0);
        int rc = kmod_paramservice_set_uds(sock_p, DIJUN_XHEE2KVM_OP_RC_PARAM, "ok");
        assert(pthread_join(th, NULL) == 0);
        assert(rc == -EPROTO);
    }

    /* 4. Adversarial: byte-by-byte fragmented send() response -> client reassembles 116B -> 0 */
    {
        struct mock_param_srv_cfg cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.listen_fd = lfd;
        cfg.fragment_reply_1b = true;
        cfg.reply_ret = 0u;
        pthread_t th;
        assert(pthread_create(&th, NULL, mock_param_srv_thread, &cfg) == 0);
        int rc = kmod_paramservice_set_uds_id(sock_p, DIJUN_XHEE2KVM_OP_RC_PARAM, "busy", 401u);
        assert(pthread_join(th, NULL) == 0);
        assert(rc == 0);
        assert_wire_request(&cfg, DIJUN_XHEE2KVM_OP_RC_PARAM, "busy", 401u);
    }

    close(lfd);
    (void)unlink(sock_p);

    /* 5. Adversarial (P1-1): real AF_UNIX listen(srv, 1) backlog saturation triggering EAGAIN */
    char sock_bl[108];
    int sbn = snprintf(sock_bl, sizeof(sock_bl), "%s/ps_bl.sock", root);
    assert(sbn > 0 && (size_t)sbn < sizeof(sock_bl));
    (void)unlink(sock_bl);

    int lfd_bl = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    assert(lfd_bl >= 0);
    struct sockaddr_un sa_bl;
    memset(&sa_bl, 0, sizeof(sa_bl));
    sa_bl.sun_family = AF_UNIX;
    memcpy(sa_bl.sun_path, sock_bl, strlen(sock_bl) + 1u);
    socklen_t salen_bl = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + strlen(sock_bl) + 1u);
    assert(bind(lfd_bl, (const struct sockaddr *)&sa_bl, salen_bl) == 0);
    assert(listen(lfd_bl, 1) == 0);

    /* 5a. Backlog full -> thread drains + accepts after 15ms -> retry succeeds with rc=0 (NEVER -ENOTCONN) */
    {
        int fillers[32];
        int nfill = saturate_unix_backlog(&sa_bl, salen_bl, fillers, 32);

        struct mock_param_srv_cfg cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.listen_fd = lfd_bl;
        cfg.drain_count = nfill;
        cfg.pre_accept_ms = 15u;
        cfg.reply_ret = 0u;
        pthread_t th;
        assert(pthread_create(&th, NULL, mock_param_srv_thread, &cfg) == 0);

        uint64_t t0 = kmod_monotonic_ms();
        int rc = kmod_paramservice_set_uds_id(sock_bl, DIJUN_XHEE2KVM_OP_RC_PARAM, "ok", 501u);
        uint64_t dt = kmod_monotonic_ms() - t0;
        assert(pthread_join(th, NULL) == 0);
        for (int k = 0; k < nfill; k++) close(fillers[k]);

        assert(rc == 0);
        assert(dt >= 10ULL);
        assert_wire_request(&cfg, DIJUN_XHEE2KVM_OP_RC_PARAM, "ok", 501u);
    }

    /* 5b. Backlog stays saturated without accept -> bounded backoff expires -> -ETIMEDOUT */
    {
        int fillers[32];
        int nfill = saturate_unix_backlog(&sa_bl, salen_bl, fillers, 32);

        uint64_t t0 = kmod_monotonic_ms();
        int rc = kmod_paramservice_set_uds_id(sock_bl, DIJUN_XHEE2KVM_OP_RC_PARAM, "ok", 502u);
        uint64_t dt = kmod_monotonic_ms() - t0;
        for (int k = 0; k < nfill; k++) close(fillers[k]);

        assert(rc == -ETIMEDOUT);
        assert(dt >= 180ULL);
    }

    close(lfd_bl);
    (void)unlink(sock_bl);

    /* 6. Negative: missing socket -> -ENOENT; relative socket -> -EINVAL */
    assert(kmod_paramservice_set_uds(sock_p, DIJUN_XHEE2KVM_OP_RC_PARAM, "ok") == -ENOENT);
    assert(kmod_paramservice_set_uds("relative.sock", DIJUN_XHEE2KVM_OP_RC_PARAM, "ok") == -EINVAL);
    printf("  [PASS] test_07_paramservice_uds_wire_protocol\n");
}

int main(int argc, char **argv)
{
    const char *cli_bin = NULL;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--bin") == 0 && i + 1 < argc) {
            cli_bin = argv[++i];
        }
    }

    int fd_before = count_open_fds();
    char root[512];
    make_scratch_dir(root, sizeof(root));

    test_01_wave0_3ko_and_xhee2kvm_ban();
    test_02_path_hardening_and_traversal_reject();
    test_03_xhee2kvm_load_positive_and_idempotent(root);
    test_04_xhee2kvm_load_negative_security_checks(root);
    test_05_xhee2kvm_unload_semantics(root);
    test_06_cli_binary_boundaries(cli_bin, root);
    test_07_paramservice_uds_wire_protocol(root);

    cleanup_tree(root);
    int fd_after = count_open_fds();
    assert(fd_before < 0 || fd_after == fd_before);

    printf("HMK1130_XHEE2KVM_LOADER_TEST=PASS fd_delta=%d\n",
           (fd_before >= 0) ? (fd_after - fd_before) : 0);
    return 0;
}
