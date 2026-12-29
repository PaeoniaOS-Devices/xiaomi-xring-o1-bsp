/* SPDX-License-Identifier: Apache-2.0
 * test_mod08_fp_sidecar_perms.c - Host 3-mode (Normal / ASan+UBSan+LSan / TSan)
 * regression test for #08 fp.v1 / keymint.v1 / gatekeeper.v1 0660 socket hardening,
 * /dev/unix/socket/dijun 0775 preservation, dual-copy parity, and init.dijun.security_fp.cfg
 * wait ordering before fingerprint_auth_host.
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
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include "dijun_sidecar_bridge.h"

extern void dijun_test_ensure_socket_perms_in_dir(const char *sock_dir);

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do {                                                \
    if (cond) {                                                              \
        g_pass++;                                                            \
    } else {                                                                 \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));    \
        g_fail++;                                                            \
    }                                                                        \
} while (0)

static int count_open_fds(void) {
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

static int bind_unix_sock(const char *path, mode_t mode) {
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(addr.sun_path)) {
        close(fd);
        return -1;
    }
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
    (void)unlink(path);
    if (bind(fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    (void)chmod(path, mode);
    return fd;
}

static void rm_tree_shallow(const char *dir) {
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *de;
    char child[512];
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        snprintf(child, sizeof(child), "%s/%s", dir, de->d_name);
        struct stat st;
        if (lstat(child, &st) == 0 && S_ISDIR(st.st_mode)) {
            rm_tree_shallow(child);
            (void)rmdir(child);
        } else {
            (void)unlink(child);
        }
    }
    closedir(d);
}

static char *read_entire_file(const char *path, size_t *out_len) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < 0 || st.st_size > 4 * 1024 * 1024) {
        close(fd);
        return NULL;
    }
    size_t sz = (size_t)st.st_size;
    char *buf = (char *)malloc(sz + 1U);
    if (!buf) {
        close(fd);
        return NULL;
    }
    size_t got = 0;
    while (got < sz) {
        ssize_t r = read(fd, buf + got, sz - got);
        if (r <= 0) break;
        got += (size_t)r;
    }
    close(fd);
    buf[got] = '\0';
    if (out_len) *out_len = got;
    return buf;
}

static void test_ensure_socket_perms(const char *tdir) {
    char sdir[300];
    snprintf(sdir, sizeof(sdir), "%s/sockdir", tdir);
    mode_t old_um = umask(0000);
    CHECK(mkdir(sdir, 0755) == 0, "create sockdir initially 0755");

    char p_fp[360], p_km[360], p_gk[360], p_aud[360], p_cam[360], p_misc[360];
    char p_victim[360], p_sym[360];
    snprintf(p_fp, sizeof(p_fp), "%s/fp.v1", sdir);
    snprintf(p_km, sizeof(p_km), "%s/keymint.v1", sdir);
    snprintf(p_gk, sizeof(p_gk), "%s/gatekeeper.v1", sdir);
    snprintf(p_aud, sizeof(p_aud), "%s/audio.v1", sdir);
    snprintf(p_cam, sizeof(p_cam), "%s/cam.v1", sdir);
    snprintf(p_misc, sizeof(p_misc), "%s/sensor.sock", sdir);
    snprintf(p_victim, sizeof(p_victim), "%s/victim.txt", tdir);
    snprintf(p_sym, sizeof(p_sym), "%s/evil.v1", sdir);

    int f_fp = bind_unix_sock(p_fp, 0660);
    int f_km = bind_unix_sock(p_km, 0660);
    int f_gk = bind_unix_sock(p_gk, 0666); /* deliberately widened -> must tighten back to 0660 */
    int f_aud = bind_unix_sock(p_aud, 0600);
    int f_cam = bind_unix_sock(p_cam, 0660);
    int f_misc = bind_unix_sock(p_misc, 0640);
    CHECK(f_fp >= 0 && f_km >= 0 && f_gk >= 0 && f_aud >= 0 && f_cam >= 0 && f_misc >= 0,
          "bind test unix sockets");

    int vfd = open(p_victim, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    CHECK(vfd >= 0, "create victim file 0600");
    if (vfd >= 0) close(vfd);
    CHECK(symlink(p_victim, p_sym) == 0, "create symlink evil.v1 -> victim");

    dijun_test_ensure_socket_perms_in_dir(sdir);

    struct stat st;
    CHECK(lstat(sdir, &st) == 0 && (st.st_mode & 0777) == 0775,
          "sockdir enforced to 0775 (never downgraded to 0755)");
    CHECK(lstat(p_fp, &st) == 0 && (st.st_mode & 0777) == 0660,
          "fp.v1 exempted from 0666 sweep and remains 0660");
    CHECK(lstat(p_km, &st) == 0 && (st.st_mode & 0777) == 0660,
          "keymint.v1 exempted from 0666 sweep and remains 0660");
    CHECK(lstat(p_gk, &st) == 0 && (st.st_mode & 0777) == 0660,
          "gatekeeper.v1 leaked 0666 tightened back to 0660");
    CHECK(lstat(p_aud, &st) == 0 && (st.st_mode & 0777) == 0666,
          "audio.v1 continues to be normalized to 0666");
    CHECK(lstat(p_cam, &st) == 0 && (st.st_mode & 0777) == 0666,
          "cam.v1 continues to be normalized to 0666");
    CHECK(lstat(p_misc, &st) == 0 && (st.st_mode & 0777) == 0666,
          "sensor.sock continues to be normalized to 0666");
    CHECK(lstat(p_victim, &st) == 0 && (st.st_mode & 0777) == 0600,
          "symlink target victim.txt mode untouched (0600)");

    /* Also verify accidentally widened fp.v1 & keymint.v1 are tightened to 0660 */
    (void)chmod(p_fp, 0666);
    (void)chmod(p_km, 0666);
    dijun_test_ensure_socket_perms_in_dir(sdir);
    CHECK(lstat(p_fp, &st) == 0 && (st.st_mode & 0777) == 0660,
          "widened fp.v1 tightened to 0660");
    CHECK(lstat(p_km, &st) == 0 && (st.st_mode & 0777) == 0660,
          "widened keymint.v1 tightened to 0660");

    /* R2-D6: Verify 0777 (world+exec bits) is stripped to 0660 while 0600 stays 0600 */
    CHECK(chmod(p_fp, 0777) == 0, "widen fp.v1 to 0777 for R2-D6 test");
    CHECK(chmod(p_gk, 0600) == 0, "tighten gatekeeper.v1 to 0600 for R2-D6 test");
    dijun_test_ensure_socket_perms_in_dir(sdir);
    CHECK(lstat(p_fp, &st) == 0 && (st.st_mode & 0777) == 0660,
          "R2-D6: 0777 fp.v1 stripped strictly to 0660");
    CHECK(lstat(p_gk, &st) == 0 && (st.st_mode & 0777) == 0600,
          "R2-D6: 0600 gatekeeper.v1 preserved without widening");

    if (f_fp >= 0) close(f_fp);
    if (f_km >= 0) close(f_km);
    if (f_gk >= 0) close(f_gk);
    if (f_aud >= 0) close(f_aud);
    if (f_cam >= 0) close(f_cam);
    if (f_misc >= 0) close(f_misc);
    (void)umask(old_um);
}

struct bridge_worker_arg {
    const char *base_dir;
    int idx;
    int err;
};

static void *bridge_conc_worker(void *p) {
    struct bridge_worker_arg *a = (struct bridge_worker_arg *)p;
    char sdir[300];
    snprintf(sdir, sizeof(sdir), "%s/br_%d", a->base_dir, a->idx);

    for (int iter = 0; iter < 4; ++iter) {
        struct dijun_bridge_cfg cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.sock_dir = sdir;
        cfg.mock_audio = true;
        cfg.enable_extra_uid = true;
        cfg.extra_allowed_uid = geteuid();
        cfg.deny_endpoint_subsys = -1;

        struct dijun_bridge_server srv;
        if (dijun_bridge_init(&srv, &cfg) != 0) {
            a->err = 1;
            return NULL;
        }
        struct stat st;
        if (lstat(sdir, &st) != 0 || (st.st_mode & 0777) != 0775) {
            dijun_bridge_shutdown(&srv);
            a->err = 2;
            return NULL;
        }
        static const char *const kSecSocks[3] = { "fp.v1", "keymint.v1", "gatekeeper.v1" };
        for (int k = 0; k < 3; ++k) {
            char sp[360];
            snprintf(sp, sizeof(sp), "%s/%s", sdir, kSecSocks[k]);
            if (lstat(sp, &st) != 0 || !S_ISSOCK(st.st_mode) || (st.st_mode & 0777) != 0660) {
                dijun_bridge_shutdown(&srv);
                a->err = 3 + k;
                return NULL;
            }
        }
        static const char *const kOpenSocks[3] = { "audio.v1", "ril.v1", "cam.v1" };
        for (int k = 0; k < 3; ++k) {
            char sp[360];
            snprintf(sp, sizeof(sp), "%s/%s", sdir, kOpenSocks[k]);
            if (lstat(sp, &st) != 0 || !S_ISSOCK(st.st_mode) || (st.st_mode & 0777) != 0666) {
                dijun_bridge_shutdown(&srv);
                a->err = 10 + k;
                return NULL;
            }
        }
        dijun_bridge_shutdown(&srv);
    }
    return NULL;
}

static void test_bridge_0660_and_concurrency(const char *tdir) {
    mode_t prev = umask(0000);
    pthread_t th[4];
    struct bridge_worker_arg args[4];
    for (int i = 0; i < 4; ++i) {
        args[i].base_dir = tdir;
        args[i].idx = i;
        args[i].err = 0;
        CHECK(pthread_create(&th[i], NULL, bridge_conc_worker, &args[i]) == 0,
              "spawn concurrent bridge_init worker");
    }
    for (int i = 0; i < 4; ++i) {
        pthread_join(th[i], NULL);
        CHECK(args[i].err == 0, "concurrent bridge_init 0660/0666/0775 clean");
    }

    /* R2-D4 + R3-REV: symlink sock_dir (with & without trailing '/') MUST be rejected with -ENOTDIR */
    char real_tgt[300], sym_dir[300], sym_dir_slash[304], sym_sock[360];
    snprintf(real_tgt, sizeof(real_tgt), "%s/sym_target", tdir);
    snprintf(sym_dir, sizeof(sym_dir), "%s/sym_sockdir", tdir);
    snprintf(sym_dir_slash, sizeof(sym_dir_slash), "%s/sym_sockdir/", tdir);
    snprintf(sym_sock, sizeof(sym_sock), "%s/audio.v1", real_tgt);
    CHECK(mkdir(real_tgt, 0700) == 0, "create 0700 symlink target dir");
    CHECK(symlink(real_tgt, sym_dir) == 0, "create symlink sock_dir decoy");
    int sym_sfd = bind_unix_sock(sym_sock, 0600);
    CHECK(sym_sfd >= 0, "bind 0600 decoy socket inside symlink target");
    struct dijun_bridge_cfg scfg;
    memset(&scfg, 0, sizeof(scfg));
    scfg.sock_dir = sym_dir;
    scfg.mock_audio = true;
    struct dijun_bridge_server ssrv;
    CHECK(dijun_bridge_init(&ssrv, &scfg) == -ENOTDIR,
          "R2-D4: dijun_bridge_init rejects symlink sock_dir with -ENOTDIR");
    scfg.sock_dir = sym_dir_slash;
    CHECK(dijun_bridge_init(&ssrv, &scfg) == -ENOTDIR,
          "R3-REV: dijun_bridge_init rejects trailing-slash symlink sock_dir/ with -ENOTDIR");
    dijun_test_ensure_socket_perms_in_dir(sym_dir);
    dijun_test_ensure_socket_perms_in_dir(sym_dir_slash);
    struct stat tst;
    CHECK(lstat(real_tgt, &tst) == 0 && (tst.st_mode & 0777) == 0700,
          "R2-D4/R3-REV: symlink target directory mode remains untouched (0700)");
    CHECK(lstat(sym_sock, &tst) == 0 && (tst.st_mode & 0777) == 0600,
          "R3-REV: ensure_dijun_socket_perms_in_dir refuses to traverse symlink dir (0600 untouched)");
    if (sym_sfd >= 0) close(sym_sfd);
    (void)unlink(sym_sock);
    (void)unlink(sym_dir);
    (void)rmdir(real_tgt);

    (void)umask(prev);
}

static void test_repo_parity_and_cfg(const char *bsp_root) {
    char p1[512], p2[512];
    size_t n1 = 0;

    snprintf(p1, sizeof(p1), "%s/sidecar-init/dijun_sidecar_init.c", bsp_root);
    snprintf(p2, sizeof(p2), "%s/vpu-bridge/src/sidecar_init/dijun_sidecar_init.c", bsp_root);
    char *b1 = read_entire_file(p1, &n1);
    CHECK(b1 != NULL && n1 > 100U, "single-source canonical present: sidecar-init/dijun_sidecar_init.c");
    CHECK(access(p2, F_OK) != 0 && errno == ENOENT,
          "stale fork removed: vpu-bridge/src/sidecar_init/dijun_sidecar_init.c");
    free(b1);

    snprintf(p1, sizeof(p1), "%s/sidecar-init/dijun_sidecar_bridge.c", bsp_root);
    snprintf(p2, sizeof(p2), "%s/vpu-bridge/src/sidecar_init/dijun_sidecar_bridge.c", bsp_root);
    b1 = read_entire_file(p1, &n1);
    CHECK(b1 != NULL && n1 > 100U, "single-source canonical present: sidecar-init/dijun_sidecar_bridge.c");
    CHECK(access(p2, F_OK) != 0 && errno == ENOENT,
          "stale fork removed: vpu-bridge/src/sidecar_init/dijun_sidecar_bridge.c");
    free(b1);

    snprintf(p1, sizeof(p1), "%s/perf-standby/configs/00c/init.dijun.security_fp.cfg", bsp_root);
    b1 = read_entire_file(p1, &n1);
    CHECK(b1 != NULL && n1 > 100U, "read init.dijun.security_fp.cfg");
    if (b1) {
        const char *pos_wait = strstr(b1, "\"wait /dev/unix/socket/dijun/fp.v1 5\"");
        const char *pos_start = strstr(b1, "\"start fingerprint_auth_host\"");
        CHECK(pos_wait != NULL, "init.dijun.security_fp.cfg contains wait /dev/unix/socket/dijun/fp.v1 5");
        CHECK(pos_start != NULL && pos_wait != NULL && pos_wait < pos_start,
              "wait /dev/unix/socket/dijun/fp.v1 5 precedes start fingerprint_auth_host");
        CHECK(strstr(b1, "\xC2\xB7") == NULL, "zero U+00B7 in init.dijun.security_fp.cfg");
        free(b1);
    }
}

int main(int argc, char **argv) {
    const char *bsp_root = (argc >= 2 && argv[1][0]) ? argv[1] : "src/xiaomi-dijun-bsp/bsp";
    const char *tmp_base = getenv("TMPDIR");
    if (!tmp_base || !tmp_base[0]) {
        fprintf(stderr, "TMPDIR must be set (no /tmp writes)\n");
        return 2;
    }

    int fd_before = count_open_fds();
    CHECK(fd_before > 0, "count_open_fds before");

    char tdir[256];
    snprintf(tdir, sizeof(tdir), "%s/m8fp_XXXXXX", tmp_base);
    CHECK(mkdtemp(tdir) != NULL, "mkdtemp work dir");

    test_ensure_socket_perms(tdir);
    test_bridge_0660_and_concurrency(tdir);
    test_repo_parity_and_cfg(bsp_root);

    rm_tree_shallow(tdir);
    (void)rmdir(tdir);

    int fd_after = count_open_fds();
    int fd_delta = fd_after - fd_before;
    CHECK(fd_delta == 0, "fd_delta == 0");

    printf("MOD08_FP_SIDECAR_PERMS_TEST %s pass=%d fail=%d fd_delta=%d\n",
           (g_fail == 0) ? "PASS" : "FAIL", g_pass, g_fail, fd_delta);
    return (g_fail == 0) ? 0 : 1;
}
