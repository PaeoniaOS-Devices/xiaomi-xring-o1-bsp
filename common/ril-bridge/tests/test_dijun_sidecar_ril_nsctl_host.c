/* SPDX-License-Identifier: Apache-2.0 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define DIJUN_NSCTL_HOST_TEST 1
#include "../tools/dijun_sidecar_ril_nsctl.c"

#include <dirent.h>
#include <time.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHK(cond, msg)                                                          \
    do {                                                                        \
        if (cond) {                                                             \
            ++g_pass;                                                           \
        } else {                                                                \
            ++g_fail;                                                           \
            fprintf(stderr, "FAIL [%s:%d] %s\n", __FILE__, __LINE__, (msg));    \
        }                                                                       \
    } while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        ++cnt;
    }
    closedir(d);
    return cnt;
}

static void make_test_tmpdir(char out_dir[512])
{
    const char *base = getenv("DIJUN_TEST_TMPDIR");
    if (!base || !base[0]) base = getenv("TMPDIR");
    if (!base || !base[0]) {
        fprintf(stderr, "ERROR: DIJUN_TEST_TMPDIR or TMPDIR must be set (no /tmp fallback)\n");
        abort();
    }
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    snprintf(out_dir, 512, "%s/nsctl_host_%d_%ld_%ld",
             base, (int)getpid(), (long)ts.tv_sec, (long)ts.tv_nsec);
    (void)mkdir(base, 0755);
    if (mkdir(out_dir, 0755) != 0 && errno != EEXIST) {
        fprintf(stderr, "ERROR: mkdir(%s) failed errno=%d\n", out_dir, errno);
        abort();
    }
}

static void rm_tree_shallow(const char *dir)
{
    DIR *dp = opendir(dir);
    if (!dp) return;
    struct dirent *de = NULL;
    char path[768];
    while ((de = readdir(dp)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        snprintf(path, sizeof(path), "%s/%s", dir, de->d_name);
        struct stat st;
        if (lstat(path, &st) == 0 && S_ISDIR(st.st_mode)) {
            rm_tree_shallow(path);
            (void)rmdir(path);
        } else {
            (void)unlink(path);
        }
    }
    closedir(dp);
    (void)rmdir(dir);
}

static int write_synthetic_elf64_aarch64(const char *path,
                                         uint16_t e_type,
                                         uint16_t e_machine,
                                         size_t total_size,
                                         const char *embedded_str,
                                         size_t embedded_offset,
                                         mode_t mode)
{
    uint8_t *buf = (uint8_t *)calloc(1, total_size);
    if (!buf) return -1;
    if (total_size >= 64u) {
        buf[0] = 0x7fu;
        buf[1] = 'E';
        buf[2] = 'L';
        buf[3] = 'F';
        buf[4] = 2u; /* ELFCLASS64 */
        buf[5] = 1u; /* ELFDATA2LSB */
        buf[6] = 1u; /* EV_CURRENT */
        buf[16] = (uint8_t)(e_type & 0xffu);
        buf[17] = (uint8_t)((e_type >> 8) & 0xffu);
        buf[18] = (uint8_t)(e_machine & 0xffu);
        buf[19] = (uint8_t)((e_machine >> 8) & 0xffu);
        buf[20] = 1u;
    }
    if (embedded_str && embedded_str[0] && embedded_offset + strlen(embedded_str) + 1u < total_size) {
        buf[embedded_offset - 1u] = 0x00u; /* explicit preceding NUL byte */
        memcpy(buf + embedded_offset, embedded_str, strlen(embedded_str) + 1u);
    }
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0) {
        free(buf);
        return -1;
    }
    int rc = nsctl_write_all_fd(fd, buf, total_size);
    close(fd);
    if (rc == 0) {
        rc = chmod(path, mode);
    }
    free(buf);
    return rc;
}

static void test_t1_sha256_vectors(const char *tdir)
{
    char hex[65];

    nsctl_sha256_buf("", 0, hex);
    CHK(strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0,
        "T1: SHA-256 empty NIST vector");

    nsctl_sha256_buf("abc", 3, hex);
    CHK(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0,
        "T1: SHA-256 'abc' NIST vector");

    const char *msg56 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    nsctl_sha256_buf(msg56, strlen(msg56), hex);
    CHK(strcmp(hex, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1") == 0,
        "T1: SHA-256 448-bit NIST vector");

    /* >64 KiB buffer vs nsctl_sha256_fd parity */
    size_t big_len = 70000u;
    uint8_t *big = (uint8_t *)malloc(big_len);
    CHK(big != NULL, "T1: alloc 70KiB");
    for (size_t i = 0; i < big_len; ++i) big[i] = (uint8_t)((i * 131u) & 0xffu);
    char hex_buf[65], hex_fd[65];
    nsctl_sha256_buf(big, big_len, hex_buf);
    char fpath[640];
    snprintf(fpath, sizeof(fpath), "%s/sha_big.bin", tdir);
    int fd = open(fpath, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0644);
    CHK(fd >= 0 && nsctl_write_all_fd(fd, big, big_len) == 0, "T1: write sha_big.bin");
    close(fd);
    CHK(nsctl_read_file_sha256(fpath, hex_fd) == 0 && strcmp(hex_buf, hex_fd) == 0,
        "T1: nsctl_sha256_fd matches buf on 70KiB");
    free(big);
    printf("[PASS] T1: FIPS 180-4 SHA-256 NIST & fd streaming vectors verified\n");
}

static void test_t2_verify_binary_snapshot(const char *tdir)
{
    char good_p[640], sym_p[640], x86_p[640], nomagic_p[640], tiny_p[640], ww_p[640], nonexec_p[640];
    snprintf(good_p, sizeof(good_p), "%s/good_arm64_pie", tdir);
    snprintf(sym_p, sizeof(sym_p), "%s/sym_arm64_pie", tdir);
    snprintf(x86_p, sizeof(x86_p), "%s/bad_x86_64", tdir);
    snprintf(nomagic_p, sizeof(nomagic_p), "%s/bad_nomagic", tdir);
    snprintf(tiny_p, sizeof(tiny_p), "%s/bad_tiny", tdir);
    snprintf(ww_p, sizeof(ww_p), "%s/bad_world_write", tdir);
    snprintf(nonexec_p, sizeof(nonexec_p), "%s/so_nonexec", tdir);

    /* Put build_id crossing the 8192-byte chunk boundary (offset 8170) to verify sliding window */
    const char *bid = "fix-r4p8-r1-r2-gate-and-hotbind-20261213";
    CHK(write_synthetic_elf64_aarch64(good_p, 3u, 183u, 16384u, bid, 8170u, 0755) == 0,
        "T2: create synthetic ELF64 AArch64 PIE");

    char good_sha[65];
    CHK(nsctl_read_file_sha256(good_p, good_sha) == 0, "T2: hash good ELF");

    struct nsctl_verify_res res;
    CHK(verify_binary_snapshot(good_p, good_sha, bid, NULL, 0, &res) == 0 &&
        res.valid == 1 && res.elf_aarch64 == 1 && res.build_id_match == 1 && res.mode == 0755u,
        "T2: positive verify succeeds across 8192B chunk boundary");

    CHK(verify_binary_snapshot(good_p,
                               "0000000000000000000000000000000000000000000000000000000000000000",
                               bid, NULL, 0, &res) != 0,
        "T2: wrong SHA-256 rejected");

    CHK(verify_binary_snapshot(good_p, good_sha, "wrong-build-id", NULL, 0, &res) != 0,
        "T2: missing build_id rejected");

    CHK(verify_binary_snapshot(good_p, good_sha, bid, "u:object_r:dijun_ril_bridge_exec:s0", 0, &res) != 0,
        "T2: expected secon rejected when SELinux xattr unavailable");

    CHK(symlink(good_p, sym_p) == 0, "T2: create symlink");
    CHK(verify_binary_snapshot(sym_p, good_sha, bid, NULL, 0, &res) != 0 &&
        strstr(res.err_msg, "symlink") != NULL,
        "T2: O_NOFOLLOW rejects symlink");

    CHK(write_synthetic_elf64_aarch64(x86_p, 3u, 62u, 8192u, bid, 200u, 0755) == 0, "T2: create x86_64 ELF");
    CHK(verify_binary_snapshot(x86_p, NULL, bid, NULL, 0, &res) != 0 && res.elf_aarch64 == 0,
        "T2: x86_64 e_machine rejected");

    CHK(write_synthetic_elf64_aarch64(nomagic_p, 3u, 183u, 8192u, bid, 200u, 0755) == 0, "T2: create no-magic");
    int fd_nm = open(nomagic_p, O_RDWR | O_CLOEXEC);
    CHK(fd_nm >= 0 && pwrite(fd_nm, "NOEL", 4, 0) == 4, "T2: corrupt ELF magic");
    if (fd_nm >= 0) close(fd_nm);
    CHK(verify_binary_snapshot(nomagic_p, NULL, bid, NULL, 0, &res) != 0,
        "T2: corrupted ELF magic rejected");

    CHK(write_synthetic_elf64_aarch64(tiny_p, 3u, 183u, 1024u, bid, 128u, 0755) == 0, "T2: create tiny file");
    CHK(verify_binary_snapshot(tiny_p, NULL, bid, NULL, 0, &res) != 0,
        "T2: undersized <4096B file rejected");

    CHK(write_synthetic_elf64_aarch64(ww_p, 3u, 183u, 8192u, bid, 200u, 0777) == 0, "T2: create 0777 file");
    CHK(verify_binary_snapshot(ww_p, NULL, bid, NULL, 0, &res) != 0,
        "T2: world-writable mode rejected");

    CHK(write_synthetic_elf64_aarch64(nonexec_p, 3u, 183u, 8192u, bid, 200u, 0644) == 0, "T2: create 0644 file");
    CHK(verify_binary_snapshot(nonexec_p, NULL, bid, NULL, 0, &res) != 0,
        "T2: 0644 non-exec rejected when allow_nonexec=0");
    CHK(verify_binary_snapshot(nonexec_p, NULL, bid, NULL, 1, &res) == 0,
        "T2: 0644 accepted when allow_nonexec=1");

    printf("[PASS] T2: verify_binary_snapshot ELF64/AArch64/O_NOFOLLOW/mode/chunk checks verified\n");
}

static void test_t3_mountinfo_depth_parser(const char *tdir)
{
    char m0[640], m1[640], m2[640], ms[640];
    snprintf(m0, sizeof(m0), "%s/mi_0", tdir);
    snprintf(m1, sizeof(m1), "%s/mi_1", tdir);
    snprintf(m2, sizeof(m2), "%s/mi_2", tdir);
    snprintf(ms, sizeof(ms), "%s/mounts_alt", tdir);

    FILE *f0 = fopen(m0, "w");
    CHK(f0 != NULL, "T3: open mi_0");
    fprintf(f0,
            "101 1 253:1 / / rw,relatime shared:1 - ext4 /dev/root rw\n"
            "102 101 253:1 /dijun_ril_bridge_old /vendor/bin/dijun_ril_bridge_old rw shared:2 - ext4 /dev/dm-0 rw\n"
            "103 101 253:1 /dijun_ril_bridge.bak /vendor/bin/dijun_ril_bridge.bak rw - ext4 /dev/dm-0 rw\n");
    fclose(f0);

    FILE *f1 = fopen(m1, "w");
    CHK(f1 != NULL, "T3: open mi_1");
    fprintf(f1,
            "101 1 253:1 / / rw shared:1 - ext4 /dev/root rw\n"
            "205 101 259:2 /dijun/r4p8_r1_hotbind/dijun_ril_bridge /vendor/bin/dijun_ril_bridge ro,nosuid shared:11 master:4 propagate_from:2 - f2fs /dev/userdata rw\n");
    fclose(f1);

    FILE *f2 = fopen(m2, "w");
    CHK(f2 != NULL, "T3: open mi_2");
    fprintf(f2,
            "205 101 259:2 /a /vendor/bin/dijun_ril_bridge rw shared:1 - f2fs /dev/userdata rw\n"
            "206 205 259:2 /b /vendor/bin/dijun_ril_bridge ro - f2fs /dev/userdata rw\n");
    fclose(f2);

    FILE *fs = fopen(ms, "w");
    CHK(fs != NULL, "T3: open mounts_alt");
    fprintf(fs,
            "/dev/userdata /vendor/bin/dijun_ril_bridge_extra f2fs rw 0 0\n"
            "/dev/userdata /vendor/bin/dijun_ril_bridge f2fs rw 0 0\n");
    fclose(fs);

    int d = -1;
    FILE *fp = fopen(m0, "re");
    CHK(nsctl_inspect_mountinfo_fp(fp, kRilTargetPath, &d) == 0 && d == 0, "T3: depth 0 with decoys");
    fclose(fp);

    fp = fopen(m1, "re");
    CHK(nsctl_inspect_mountinfo_fp(fp, kRilTargetPath, &d) == 0 && d == 1, "T3: depth 1 with multi opt fields");
    fclose(fp);

    fp = fopen(m2, "re");
    CHK(nsctl_inspect_mountinfo_fp(fp, kRilTargetPath, &d) == 0 && d == 2, "T3: stacked depth 2");
    fclose(fp);

    fp = fopen(ms, "re");
    CHK(nsctl_inspect_mounts_fp(fp, kRilTargetPath, &d) == 0 && d == 1, "T3: /proc/self/mounts fallback exact");
    fclose(fp);

    printf("[PASS] T3: mountinfo col-5 exact & stacked depth parser verified\n");
}

static void write_proc_pid(const char *proc_root, int pid, const char *stat_line,
                           const char *cmdline, const char *comm)
{
    char pdir[512], p[768];
    snprintf(pdir, sizeof(pdir), "%s/%d", proc_root, pid);
    (void)mkdir(pdir, 0755);
    snprintf(p, sizeof(p), "%s/stat", pdir);
    FILE *fs = fopen(p, "w");
    if (fs) { fputs(stat_line, fs); fclose(fs); }
    snprintf(p, sizeof(p), "%s/cmdline", pdir);
    FILE *fc = fopen(p, "wb");
    if (fc) { fwrite(cmdline, 1, strlen(cmdline) + 1u, fc); fclose(fc); }
    snprintf(p, sizeof(p), "%s/comm", pdir);
    FILE *fm = fopen(p, "w");
    if (fm) { fputs(comm, fm); fclose(fm); }
}

static void test_t4_pid_identity_and_ns_filter(const char *tdir)
{
    char proc_root[640];
    snprintf(proc_root, sizeof(proc_root), "%s/fake_proc", tdir);
    CHK(mkdir(proc_root, 0755) == 0, "T4: mkdir fake_proc");

    /* Fake ns files: 5001 is Sidecar ns inode (file A), 5002 shares ns (hardlink to A), 6001 is host ns (file B) */
    char ns_a[768], ns_b[768];
    snprintf(ns_a, sizeof(ns_a), "%s/ns_sidecar", proc_root);
    snprintf(ns_b, sizeof(ns_b), "%s/ns_host", proc_root);
    FILE *fa = fopen(ns_a, "w"); if (fa) { fputs("sc", fa); fclose(fa); }
    FILE *fb = fopen(ns_b, "w"); if (fb) { fputs("hs", fb); fclose(fb); }

    const char *stage = "/data/vendor/dijun/r4p8_r1_hotbind/dijun_ril_bridge";
    write_proc_pid(proc_root, 5001, "5001 (dijun_sidecar_i) S 1 1 1", "/system/bin/dijun_sidecar_init", "dijun_sidecar_i\n");
    write_proc_pid(proc_root, 5002, "5002 (dijun_ril_bridg) S 5001 5001 5001", stage, "dijun_ril_bridg\n");
    write_proc_pid(proc_root, 5003, "5003 (dijun_ril_bridg) Z 5001 5001 5001", "/vendor/bin/dijun_ril_bridge", "dijun_ril_bridg\n");
    write_proc_pid(proc_root, 5004, "5004 (toybox_recycled) S 5001 5001 5001", "/system/bin/toybox", "toybox_recycled\n");
    write_proc_pid(proc_root, 6001, "6001 (dijun_ril_bridg) S 1 1 1", "/vendor/bin/dijun_ril_bridge", "dijun_ril_bridg\n");

    char ns_link[768];
    int sc_pids[] = {5001, 5002, 5003, 5004};
    for (size_t i = 0; i < 4; ++i) {
        snprintf(ns_link, sizeof(ns_link), "%s/%d/ns", proc_root, sc_pids[i]);
        (void)mkdir(ns_link, 0755);
        snprintf(ns_link, sizeof(ns_link), "%s/%d/ns/mnt", proc_root, sc_pids[i]);
        CHK(link(ns_a, ns_link) == 0, "T4: link Sidecar mnt ns");
    }
    snprintf(ns_link, sizeof(ns_link), "%s/6001/ns", proc_root);
    (void)mkdir(ns_link, 0755);
    snprintf(ns_link, sizeof(ns_link), "%s/6001/ns/mnt", proc_root);
    CHK(link(ns_b, ns_link) == 0, "T4: link host mnt ns");

    int staged = 0;
    CHK(nsctl_pid_matches_ril(proc_root, 5002, stage, &staged) == 1 && staged == 1, "T4: matches Sidecar staged RIL");
    CHK(nsctl_pid_matches_ril(proc_root, 5003, stage, NULL) == 0, "T4: zombie PID rejected");
    CHK(nsctl_pid_matches_ril(proc_root, 5004, stage, NULL) == 0, "T4: recycled toybox PID rejected");

    dev_t sdev = 0; ino_t sino = 0;
    CHK(nsctl_capture_mnt_ns(proc_root, 5001, &sdev, &sino) == 0, "T4: capture ns dev/ino");
    pid_t out_pids[8];
    int has_staged = 0;
    size_t n = collect_sidecar_ril_pids(proc_root, sdev, sino, 1, stage, out_pids, 8, &has_staged);
    CHK(n == 1 && out_pids[0] == 5002 && has_staged == 1,
        "T4: collect_sidecar_ril_pids isolates Sidecar ns and filters zombie/unrelated");

    printf("[PASS] T4: PID identity & Sidecar mount-ns isolation checks verified\n");
}

static void test_t5_double_fork_detached_spawn(void)
{
    const char *sleep_bin = (access("/bin/sleep", X_OK) == 0) ? "/bin/sleep" : "/usr/bin/sleep";
    char *const argv_ok[] = { (char *)sleep_bin, (char *)"10", NULL };
    char *const envp_ok[] = { (char *)"LC_ALL=C", NULL };
    struct host_cg_fds cg = { -1, -1, -1 };

    int exec_err = 0;
    pid_t gpid = nsctl_spawn_detached_exec(sleep_bin, argv_ok, envp_ok, &cg, 0, NULL, 2, &exec_err);
    CHK(gpid > 1 && exec_err == 0, "T5: double-fork spawn sleep succeeds");
    CHK(nsctl_pid_alive_not_zombie(gpid) == 1, "T5: detached grandchild alive");
    if (gpid > 1) {
        (void)kill(gpid, SIGKILL);
        usleep(50000);
    }

    char *const argv_bad[] = { (char *)"/nonexistent/dijun_missing_exec_1234", NULL };
    exec_err = 0;
    pid_t bad_pid = nsctl_spawn_detached_exec("/nonexistent/dijun_missing_exec_1234",
                                              argv_bad, envp_ok, &cg, 0, NULL, 2, &exec_err);
    CHK(bad_pid == -1 && exec_err == ENOENT, "T5: failed exec reports exact ENOENT via O_CLOEXEC err_pipe");

    printf("[PASS] T5: double-fork detached spawn & O_CLOEXEC exec error pipe verified\n");
}

static void test_t6_cli_verify_and_fd_hygiene(const char *tdir)
{
    char good_p[640];
    snprintf(good_p, sizeof(good_p), "%s/cli_good_arm64", tdir);
    const char *bid = "fix-r4p8-r1-r2-gate-and-hotbind-20261213";
    CHK(write_synthetic_elf64_aarch64(good_p, 3u, 183u, 8192u, bid, 256u, 0755) == 0,
        "T6: create cli_good_arm64");
    char sha[65];
    CHK(nsctl_read_file_sha256(good_p, sha) == 0, "T6: sha cli_good_arm64");

    char *argv_help[] = { (char *)"nsctl", (char *)"--help", NULL };
    CHK(nsctl_cli_main(2, argv_help) == 0, "T6: --help exits 0");

    char *argv_vok[] = {
        (char *)"nsctl", (char *)"verify", good_p,
        (char *)"--expect-sha256", sha,
        (char *)"--expect-build-id", (char *)bid,
        NULL
    };
    CHK(nsctl_cli_main(7, argv_vok) == 0, "T6: cli verify positive exits 0");

    char *argv_vbad[] = {
        (char *)"nsctl", (char *)"verify", good_p,
        (char *)"--expect-build-id", (char *)"stale-build-id",
        NULL
    };
    CHK(nsctl_cli_main(5, argv_vbad) == 3, "T6: cli verify bad build_id exits 3");

    char *argv_bpid[] = { (char *)"nsctl", (char *)"status", (char *)"abc", NULL };
    CHK(nsctl_cli_main(3, argv_bpid) == 1, "T6: invalid sidecar_init_pid exits 1");

    printf("[PASS] T6: nsctl CLI verify & error codes verified\n");
}

int main(void)
{
    int fd_before = count_open_fds();
    char tdir[512];
    make_test_tmpdir(tdir);

    test_t1_sha256_vectors(tdir);
    test_t2_verify_binary_snapshot(tdir);
    test_t3_mountinfo_depth_parser(tdir);
    test_t4_pid_identity_and_ns_filter(tdir);
    test_t5_double_fork_detached_spawn();
    test_t6_cli_verify_and_fd_hygiene(tdir);

    rm_tree_shallow(tdir);
    int fd_after = count_open_fds();
    CHK(fd_before == fd_after, "FD count unchanged (fd_delta == 0)");
    printf("RESULT: PASS=%d FAIL=%d fd_before=%d fd_after=%d fd_delta=%d\n",
           g_pass, g_fail, fd_before, fd_after, fd_after - fd_before);
    return (g_fail == 0) ? 0 : 1;
}
