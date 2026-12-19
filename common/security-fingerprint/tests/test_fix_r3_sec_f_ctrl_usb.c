/* SPDX-License-Identifier: Apache-2.0
 * test_fix_r3_sec_f_ctrl_usb.c - Adversarial regression tests for:
 *   3(d)(b): dijun_ctrl_agent & dijun_log_agent_server OHOS 7.0 SO_PEERSEC (o:r: / :x<num>),
 *            appspawn 275B NUL-padded /proc/<pid>/cmdline, :sys/<ext> UIExtension,
 *            argv[1] injection rejection, symlink rejection, status > 2048B, 8-thread TSan.
 *   4(c):    dijun_usb_udc_guard sys_usb_param vs musl_param priority, MAX_RETRIES=3 reset
 *            across 5 recovery edges (vbus rise, attach rise, pure_charger exit,
 *            persist.hdc.mode.usb 0->1 with/without ffs, unplugged_idle), and pure-charger NOOP.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#define DIJUN_USB_GUARD_UNIT_TEST 1
#include "../../typec-charging/src/usb_guard/dijun_usb_udc_guard.c"

#include "dijun_ctrl_agent.h"
#include "dijun_log_agent_server.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK_R(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "[R3F_CU_FAIL] line=%d: %s\n", __LINE__, (msg)); } \
} while (0)

static int count_open_fds_r(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') cnt++;
    }
    closedir(d);
    return cnt - 1;
}

static int mkdir_p_r(const char *path) {
    char tmp[512];
    size_t len = strlen(path);
    if (len == 0u || len >= sizeof(tmp)) return -1;
    memcpy(tmp, path, len + 1u);
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    return (mkdir(tmp, 0755) == 0 || errno == EEXIST) ? 0 : -1;
}

static int rm_tree_r(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return 0;
    if (!S_ISDIR(st.st_mode)) return unlink(path);
    DIR *d = opendir(path);
    if (!d) return -1;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char sub[1024];
        snprintf(sub, sizeof(sub), "%s/%s", path, de->d_name);
        (void)rm_tree_r(sub);
    }
    closedir(d);
    return rmdir(path);
}

static int write_bytes_r(const char *path, const void *data, size_t len) {
    char dir[512];
    snprintf(dir, sizeof(dir), "%s", path);
    char *sl = strrchr(dir, '/');
    if (sl) {
        *sl = '\0';
        (void)mkdir_p_r(dir);
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -errno;
    size_t off = 0u;
    while (off < len) {
        ssize_t w = write(fd, (const uint8_t *)data + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            close(fd);
            return e;
        }
        off += (size_t)w;
    }
    close(fd);
    return 0;
}

static int write_text_r(const char *path, const char *s) {
    return write_bytes_r(path, s, strlen(s));
}

typedef struct {
    pid_t pid;
    uid_t uid;
    gid_t gid;
    const char *sec;
    int sec_rc;
} mock_peer_t;

static int mock_ctrl_cred(int cfd, dijun_ctrl_peer_cred_t *out, void *ctx) {
    (void)cfd;
    const mock_peer_t *m = (const mock_peer_t *)ctx;
    out->pid = m->pid;
    out->uid = m->uid;
    out->gid = m->gid;
    return 0;
}

static int mock_ctrl_sec(int cfd, char *out, size_t cap, void *ctx) {
    (void)cfd;
    const mock_peer_t *m = (const mock_peer_t *)ctx;
    if (m->sec_rc != 0) return m->sec_rc;
    size_t n = strlen(m->sec);
    if (n >= cap) return -E2BIG;
    memcpy(out, m->sec, n + 1u);
    return 0;
}

static int mock_log_cred(int cfd, dijun_peer_cred_t *out, void *ctx) {
    (void)cfd;
    const mock_peer_t *m = (const mock_peer_t *)ctx;
    out->pid = m->pid;
    out->uid = m->uid;
    out->gid = m->gid;
    return 0;
}

static void make_fake_proc(const char *proc_root, pid_t pid, uid_t uid, gid_t gid,
                           const void *cmdline, size_t cmdline_len, size_t status_pad_bytes) {
    char pdir[512], pfile[640];
    snprintf(pdir, sizeof(pdir), "%s/%d", proc_root, (int)pid);
    (void)rm_tree_r(pdir);
    (void)mkdir_p_r(pdir);

    snprintf(pfile, sizeof(pfile), "%s/stat", pdir);
    char stat_buf[256];
    snprintf(stat_buf, sizeof(stat_buf),
             "%d (com.dijun.contr) S 1 1 1 0 -1 4194304 10 0 0 0 1 1 0 0 20 0 1 0 987654 100 10\n",
             (int)pid);
    (void)write_text_r(pfile, stat_buf);

    snprintf(pfile, sizeof(pfile), "%s/status", pdir);
    char sbuf[4096];
    size_t pos = 0u;
    pos += (size_t)snprintf(sbuf + pos, sizeof(sbuf) - pos, "Name:\tcom.dijun.ctrl\n");
    while (pos < status_pad_bytes && pos + 64u < sizeof(sbuf) - 160u) {
        pos += (size_t)snprintf(sbuf + pos, sizeof(sbuf) - pos,
                                "XPadLine:\t0123456789abcdef0123456789abcdef\n");
    }
    pos += (size_t)snprintf(sbuf + pos, sizeof(sbuf) - pos,
                            "Uid:\t%u\t%u\t%u\t%u\nGid:\t%u\t%u\t%u\t%u\n",
                            (unsigned)uid, (unsigned)uid, (unsigned)uid, (unsigned)uid,
                            (unsigned)gid, (unsigned)gid, (unsigned)gid, (unsigned)gid);
    (void)write_bytes_r(pfile, sbuf, pos);

    snprintf(pfile, sizeof(pfile), "%s/cmdline", pdir);
    (void)write_bytes_r(pfile, cmdline ? cmdline : "", cmdline_len);
}

typedef struct {
    const char *proc_root;
    int tid;
    int ok;
    int bad;
} peer_tsan_arg_t;

static void *peer_tsan_worker(void *arg) {
    peer_tsan_arg_t *a = (peer_tsan_arg_t *)arg;
    for (int i = 0; i < 80; ++i) {
        int allow_case = ((a->tid + i) & 1) == 0;
        mock_peer_t mp;
        mp.pid = allow_case ? 41001 : 41002;
        mp.uid = 20020105u;
        mp.gid = 20020105u;
        mp.sec = allow_case ? "o:r:system_basic_hap:s0:x81,x334,x512,x868,x1024"
                            : "o:r:normal_hap:s0:x81";
        mp.sec_rc = 0;

        dijun_ctrl_peer_policy_t pol;
        dijun_ctrl_policy_defaults(&pol);
        snprintf(pol.proc_root, sizeof(pol.proc_root), "%s", a->proc_root);
        pol.require_peersec = 1;
        pol.peer_cred_fn = mock_ctrl_cred;
        pol.peer_cred_ctx = &mp;
        pol.peer_sec_fn = mock_ctrl_sec;
        pol.peer_sec_ctx = &mp;

        dijun_ctrl_peer_cred_t out;
        char reason[128] = {0};
        int rc = dijun_ctrl_verify_peer(0, &pol, &out, reason, sizeof(reason));
        if ((allow_case && rc == 0) || (!allow_case && rc != 0)) {
            a->ok++;
        } else {
            a->bad++;
        }
    }
    return NULL;
}

static void test_ctrl_and_log_agent_3db(const char *base_dir) {
    char proc_root[512];
    snprintf(proc_root, sizeof(proc_root), "%s/proc", base_dir);
    (void)mkdir_p_r(proc_root);

    const uid_t app_uid = 20020105u; /* user 100, app 20105 */
    const gid_t app_gid = 20020105u;

    /* Exact 275-byte appspawn.cfg NUL-padded cmdline for com.dijun.control */
    uint8_t cmd275_main[275];
    memset(cmd275_main, 0, sizeof(cmd275_main));
    memcpy(cmd275_main, "com.dijun.control", strlen("com.dijun.control"));
    make_fake_proc(proc_root, 41001, app_uid, app_gid, cmd275_main, sizeof(cmd275_main), 0u);

    /* Exact 275-byte appspawn.cfg NUL-padded cmdline for UIExtension :sys/commonUI */
    uint8_t cmd275_ui[275];
    memset(cmd275_ui, 0, sizeof(cmd275_ui));
    memcpy(cmd275_ui, "com.dijun.control:sys/commonUI", strlen("com.dijun.control:sys/commonUI"));
    make_fake_proc(proc_root, 41002, app_uid, app_gid, cmd275_ui, sizeof(cmd275_ui), 0u);

    /* Verify negative client_fd is strictly rejected with -EINVAL */
    {
        dijun_ctrl_peer_policy_t npol;
        dijun_ctrl_policy_defaults(&npol);
        dijun_ctrl_peer_cred_t nout;
        char nreason[64] = {0};
        CHECK_R(dijun_ctrl_verify_peer(-1, &npol, &nout, nreason, sizeof(nreason)) == -EINVAL,
                "negative client_fd -> -EINVAL");
    }

    /* 1. SO_PEERSEC positive cases (OHOS 7.0 o:r: / :x<num> and legacy u:r: / :c<num>) */
    const char *good_secs[] = {
        "u:r:system_basic_hap:s0",
        "o:r:system_basic_hap:s0",
        "o:r:system_basic_hap:s0:x81",
        "o:r:system_basic_hap:s0:x81,x334,x512,x868,x1024",
        "o:r:dijun_control_hap:s0:x0.x1023",
        "u:r:dijun_control_hap:s0:c100,c200",
        "u:r:system_basic_hap:s0:c0.c255",
        "o:r:system_basic_hap:s0:x1.x5,c10.c20",
        "o:r:system_basic_hap:s0:x999999",
    };
    for (size_t i = 0; i < sizeof(good_secs) / sizeof(good_secs[0]); ++i) {
        mock_peer_t mp = { 41002, app_uid, app_gid, good_secs[i], 0 };
        dijun_ctrl_peer_policy_t pol;
        dijun_ctrl_policy_defaults(&pol);
        snprintf(pol.proc_root, sizeof(pol.proc_root), "%s", proc_root);
        pol.require_peersec = 1;
        pol.peer_cred_fn = mock_ctrl_cred;
        pol.peer_cred_ctx = &mp;
        pol.peer_sec_fn = mock_ctrl_sec;
        pol.peer_sec_ctx = &mp;
        dijun_ctrl_peer_cred_t out;
        char reason[128] = {0};
        int rc = dijun_ctrl_verify_peer(0, &pol, &out, reason, sizeof(reason));
        CHECK_R(rc == 0, good_secs[i]);
    }

    /* Root peersec positive cases */
    make_fake_proc(proc_root, 1, 0u, 0u, "init", 5u, 0u);
    const char *root_secs[] = { "o:r:init:s0", "u:r:init:s0", "o:r:su:s0", "u:r:dijun_ctrl_agent:s0" };
    for (size_t i = 0; i < sizeof(root_secs) / sizeof(root_secs[0]); ++i) {
        mock_peer_t mp = { 1, 0u, 0u, root_secs[i], 0 };
        dijun_ctrl_peer_policy_t pol;
        dijun_ctrl_policy_defaults(&pol);
        snprintf(pol.proc_root, sizeof(pol.proc_root), "%s", proc_root);
        pol.require_peersec = 1;
        pol.require_peersec_for_root = 1;
        pol.peer_cred_fn = mock_ctrl_cred;
        pol.peer_cred_ctx = &mp;
        pol.peer_sec_fn = mock_ctrl_sec;
        pol.peer_sec_ctx = &mp;
        dijun_ctrl_peer_cred_t out;
        char reason[128] = {0};
        CHECK_R(dijun_ctrl_verify_peer(0, &pol, &out, reason, sizeof(reason)) == 0, root_secs[i]);
    }

    /* 2. SO_PEERSEC negative Fail-Closed cases */
    const char *bad_secs[] = {
        "o:r:normal_hap:s0:x81",
        "o:r:normal_hap:s0:x100",
        "o:r:debug_hap:s0:x1",
        "o:r:system_basic_hap_evil:s0",
        "x:r:system_basic_hap:s0",
        "u:object_r:system_basic_hap:s0",
        "o:r:system_basic_hap:s1",
        "o:r:system_basic_hap:s0:",
        "o:r:system_basic_hap:s0:x",
        "o:r:system_basic_hap:s0:c",
        "o:r:system_basic_hap:s0:x81,",
        "o:r:system_basic_hap:s0:x81.",
        "o:r:system_basic_hap:s0:x81,,x82",
        "o:r:system_basic_hap:s0:z81",
        "o:r:system_basic_hap:s0:c1.x2",
        "o:r:system_basic_hap:s0:x2.c1",
        "o:r:system_basic_hap:s0:c1.c2.c3",
        "o:r:system_basic_hap:s0:x512.x1",   /* reversed MLS range (BUG11) */
        "u:r:system_basic_hap:s0:c10.c2",    /* reversed MLS range (BUG11) */
        "o:r:system_basic_hap:s0:x1234567",
        "u:r:init:s0",              /* non-root impersonating init */
        "o:r:dijun_ctrl_agent:s0",  /* non-root impersonating agent */
        "",
    };
    for (size_t i = 0; i < sizeof(bad_secs) / sizeof(bad_secs[0]); ++i) {
        mock_peer_t mp = { 41001, app_uid, app_gid, bad_secs[i], 0 };
        dijun_ctrl_peer_policy_t pol;
        dijun_ctrl_policy_defaults(&pol);
        snprintf(pol.proc_root, sizeof(pol.proc_root), "%s", proc_root);
        pol.require_peersec = 1;
        pol.peer_cred_fn = mock_ctrl_cred;
        pol.peer_cred_ctx = &mp;
        pol.peer_sec_fn = mock_ctrl_sec;
        pol.peer_sec_ctx = &mp;
        dijun_ctrl_peer_cred_t out;
        char reason[128] = {0};
        int rc = dijun_ctrl_verify_peer(0, &pol, &out, reason, sizeof(reason));
        CHECK_R(rc != 0, bad_secs[i]);
    }

    /* 3. Cmdline positive cases (both ctrl-agent & log-agent) */
    uint8_t *big_ok = (uint8_t *)calloc(1, 16384u);
    CHECK_R(big_ok != NULL, "calloc 16384");
    memcpy(big_ok, "com.dijun.control:sys/commonUI", strlen("com.dijun.control:sys/commonUI"));
    make_fake_proc(proc_root, 41010, app_uid, app_gid, big_ok, 4096u, 0u);
    make_fake_proc(proc_root, 41011, app_uid, app_gid, big_ok, 16384u, 2500u); /* status > 2048B */
    const char *ext_ok = "com.dijun.control:SettingsMenuExtAbility";
    make_fake_proc(proc_root, 41012, app_uid, app_gid, ext_ok, strlen(ext_ok) + 1u, 0u);
    const char *sys_inst1 = "com.dijun.control:sys/commonUI:1";
    make_fake_proc(proc_root, 41013, app_uid, app_gid, sys_inst1, strlen(sys_inst1) + 1u, 0u);
    const char *sys_inst6 = "com.dijun.control:sys/commonUI:123456";
    make_fake_proc(proc_root, 41014, app_uid, app_gid, sys_inst6, strlen(sys_inst6) + 1u, 0u);
    pid_t ok_pids[] = { 41001, 41002, 41010, 41011, 41012, 41013, 41014 };
    for (size_t i = 0; i < sizeof(ok_pids) / sizeof(ok_pids[0]); ++i) {
        mock_peer_t mp = { ok_pids[i], app_uid, app_gid, "o:r:system_basic_hap:s0:x81", 0 };
        dijun_ctrl_peer_policy_t cpol;
        dijun_ctrl_policy_defaults(&cpol);
        snprintf(cpol.proc_root, sizeof(cpol.proc_root), "%s", proc_root);
        cpol.peer_cred_fn = mock_ctrl_cred; cpol.peer_cred_ctx = &mp;
        cpol.peer_sec_fn = mock_ctrl_sec;   cpol.peer_sec_ctx = &mp;
        dijun_ctrl_peer_cred_t cout;
        char creason[128] = {0};
        CHECK_R(dijun_ctrl_verify_peer(0, &cpol, &cout, creason, sizeof(creason)) == 0,
                "ctrl cmdline ok");

        dijun_peer_policy_t lpol;
        dijun_peer_policy_defaults(&lpol);
        snprintf(lpol.proc_root, sizeof(lpol.proc_root), "%s", proc_root);
        lpol.peer_cred_fn = mock_log_cred; lpol.peer_cred_ctx = &mp;
        dijun_peer_cred_t lout;
        char lreason[128] = {0};
        CHECK_R(dijun_verify_peer_socket(0, &lpol, &lout, lreason, sizeof(lreason)) == 0,
                "log cmdline ok");
    }
    free(big_ok);

    /* 4. Cmdline negative cases (both ctrl-agent & log-agent) */
    make_fake_proc(proc_root, 41020, app_uid, app_gid, "", 0u, 0u); /* empty */
    uint8_t all_nul[275];
    memset(all_nul, 0, sizeof(all_nul));
    make_fake_proc(proc_root, 41021, app_uid, app_gid, all_nul, sizeof(all_nul), 0u); /* all NUL */

    uint8_t *too_big = (uint8_t *)calloc(1, 16385u);
    CHECK_R(too_big != NULL, "calloc 16385");
    memcpy(too_big, "com.dijun.control", strlen("com.dijun.control"));
    make_fake_proc(proc_root, 41022, app_uid, app_gid, too_big, 16385u, 0u);
    free(too_big);

    uint8_t long_a0[260];
    memset(long_a0, 'a', sizeof(long_a0));
    memcpy(long_a0, "com.dijun.control:", strlen("com.dijun.control:"));
    make_fake_proc(proc_root, 41023, app_uid, app_gid, long_a0, sizeof(long_a0), 0u);

    /* Extra argv[1] hidden after offset 260 in NUL-padded appspawn buffer */
    uint8_t inj[300];
    memset(inj, 0, sizeof(inj));
    memcpy(inj, "com.dijun.control", strlen("com.dijun.control"));
    memcpy(inj + 260, "--hidden", strlen("--hidden"));
    make_fake_proc(proc_root, 41024, app_uid, app_gid, inj, sizeof(inj), 0u);

    /* BUG9: argv[1] = "\n" / "\r" after NUL separator and mixed "\n\0" MUST be rejected */
    const uint8_t inj_nl[] = "com.dijun.control\0\n\0";
    make_fake_proc(proc_root, 41025, app_uid, app_gid, inj_nl, sizeof(inj_nl) - 1u, 0u);
    const uint8_t inj_cr[] = "com.dijun.control\0\r\0";
    make_fake_proc(proc_root, 41026, app_uid, app_gid, inj_cr, sizeof(inj_cr) - 1u, 0u);
    const uint8_t inj_mix[] = "com.dijun.control\n\0";
    make_fake_proc(proc_root, 41027, app_uid, app_gid, inj_mix, sizeof(inj_mix) - 1u, 0u);

    const char *bad_cmds[] = {
        "com.dijun.control:bad/path",
        "com.dijun.control:../evil",
        "com.dijun.control:sys/",
        "com.dijun.control:sys/a/b",
        "com.dijun.control:sys/..",
        "com.dijun.control:sys/.hidden",
        "com.dijun.control:sys/foo:bar",
        "com.dijun.control.evil",
        "com.dijun.control:sys/commonUI:",
        "com.dijun.control:sys/commonUI:1:2",
        "com.dijun.control:sys/commonUI:1234567",
        "com.dijun.control:sys/:1",
    };
    for (size_t i = 0; i < sizeof(bad_cmds) / sizeof(bad_cmds[0]); ++i) {
        make_fake_proc(proc_root, 41030 + (pid_t)i, app_uid, app_gid,
                       bad_cmds[i], strlen(bad_cmds[i]) + 1u, 0u);
    }

    /* Symlink cmdline */
    make_fake_proc(proc_root, 41050, app_uid, app_gid, "com.dijun.control", 18u, 0u);
    char sym_path[640], tgt_path[640];
    snprintf(tgt_path, sizeof(tgt_path), "%s/real_cmd", base_dir);
    (void)write_text_r(tgt_path, "com.dijun.control");
    snprintf(sym_path, sizeof(sym_path), "%s/41050/cmdline", proc_root);
    (void)unlink(sym_path);
    CHECK_R(symlink(tgt_path, sym_path) == 0, "create cmdline symlink");

    struct { pid_t pid; const char *expect_substr; } neg_cases[] = {
        { 41020, "proc_cmdline_empty" },
        { 41021, "proc_cmdline_empty" },
        { 41022, "proc_cmdline_oversize" },
        { 41023, "proc_cmdline_argv0_oversize" },
        { 41024, "cmdline_extra_argv_rejected" },
        { 41025, "cmdline_extra_argv_rejected" },
        { 41026, "cmdline_extra_argv_rejected" },
        { 41027, "cmdline_extra_argv_rejected" },
        { 41030, "cmdline_mismatch" },
        { 41031, "cmdline_mismatch" },
        { 41032, "cmdline_mismatch" },
        { 41033, "cmdline_mismatch" },
        { 41034, "cmdline_mismatch" },
        { 41035, "cmdline_mismatch" },
        { 41036, "cmdline_mismatch" },
        { 41037, "cmdline_mismatch" },
        { 41038, "cmdline_mismatch" },
        { 41039, "cmdline_mismatch" },
        { 41040, "cmdline_mismatch" },
        { 41041, "cmdline_mismatch" },
        { 41050, "proc_cmdline_read_failed" },
    };
    for (size_t i = 0; i < sizeof(neg_cases) / sizeof(neg_cases[0]); ++i) {
        mock_peer_t mp = { neg_cases[i].pid, app_uid, app_gid, "o:r:system_basic_hap:s0:x81", 0 };
        dijun_ctrl_peer_policy_t cpol;
        dijun_ctrl_policy_defaults(&cpol);
        snprintf(cpol.proc_root, sizeof(cpol.proc_root), "%s", proc_root);
        cpol.peer_cred_fn = mock_ctrl_cred; cpol.peer_cred_ctx = &mp;
        cpol.peer_sec_fn = mock_ctrl_sec;   cpol.peer_sec_ctx = &mp;
        dijun_ctrl_peer_cred_t cout;
        char creason[128] = {0};
        int crc = dijun_ctrl_verify_peer(0, &cpol, &cout, creason, sizeof(creason));
        CHECK_R(crc != 0 && strstr(creason, neg_cases[i].expect_substr) != NULL,
                neg_cases[i].expect_substr);

        dijun_peer_policy_t lpol;
        dijun_peer_policy_defaults(&lpol);
        snprintf(lpol.proc_root, sizeof(lpol.proc_root), "%s", proc_root);
        lpol.peer_cred_fn = mock_log_cred; lpol.peer_cred_ctx = &mp;
        dijun_peer_cred_t lout;
        char lreason[128] = {0};
        int lrc = dijun_verify_peer_socket(0, &lpol, &lout, lreason, sizeof(lreason));
        CHECK_R(lrc != 0, "log agent reject negative cmdline");
    }

    /* 5. 8-thread concurrent TSan stress */
    pthread_t ths[8];
    peer_tsan_arg_t args[8];
    for (int t = 0; t < 8; ++t) {
        args[t].proc_root = proc_root;
        args[t].tid = t;
        args[t].ok = 0;
        args[t].bad = 0;
        CHECK_R(pthread_create(&ths[t], NULL, peer_tsan_worker, &args[t]) == 0, "spawn tsan peer worker");
    }
    for (int t = 0; t < 8; ++t) {
        (void)pthread_join(ths[t], NULL);
        CHECK_R(args[t].ok == 80 && args[t].bad == 0, "tsan peer worker 80/80");
    }
}

static void write_param_ws(const char *root, const char *ws_name, const char *kv) {
    unsigned char buf[192];
    memset(buf, 0, sizeof(buf));
    size_t n = strlen(kv);
    if (n + 6u > sizeof(buf)) n = sizeof(buf) - 6u;
    memcpy(buf + 4, kv, n);
    char path[640];
    snprintf(path, sizeof(path), "%s/dev/__parameters__/%s", root, ws_name);
    (void)write_bytes_r(path, buf, n + 6u);
}

#define R3F_UDC_NAME   "e1ac0000.dwc3"
#define R3F_GADGET_DIR "/config/usb_gadget/dijun"

struct r3f_usb_ctx {
    uint64_t now_ms;
    uint64_t uptime_ms;
    int desktop_ready;
};

static uint64_t r3f_now_ms(void *ctx) { return ((struct r3f_usb_ctx *)ctx)->now_ms; }
static uint64_t r3f_uptime_ms(void *ctx, const char *root) {
    (void)root;
    return ((struct r3f_usb_ctx *)ctx)->uptime_ms;
}
static int r3f_desktop_ready(void *ctx, const char *root) {
    (void)root;
    return ((struct r3f_usb_ctx *)ctx)->desktop_ready;
}

static bool r3f_poll_usb(const char *root, struct r3f_usb_ctx *uctx, struct guard_state *gs) {
    char gdir[512];
    snprintf(gdir, sizeof(gdir), "%s%s", root, R3F_GADGET_DIR);
    struct guard_ops ops;
    memset(&ops, 0, sizeof(ops));
    ops.ctx = uctx;
    ops.now_ms = r3f_now_ms;
    ops.uptime_ms = r3f_uptime_ms;
    ops.read_hdc_usb_mode = default_read_hdc_usb_mode;
    ops.read_desktop_ready = r3f_desktop_ready;
    ops.read_usb_func_mode = default_read_usb_func_mode;
    bool rebound = false;
    (void)guard_poll_once_ex(root, R3F_UDC_NAME, gdir,
                             1000u, 0u, false, NULL, &ops, gs, &rebound);
    return rebound;
}

static void setup_usb_mock_root(const char *root, int with_ffs_link, int ep1_ready,
                                const char *udc_state, const char *udc_file,
                                int vbus_online, const char *usb_type) {
    char p[640], tgt[640];
    (void)rm_tree_r(root);
    snprintf(p, sizeof(p), "%s/sys/class/udc/%s/state", root, R3F_UDC_NAME);
    (void)write_text_r(p, udc_state);
    snprintf(p, sizeof(p), "%s/config/usb_gadget/dijun/UDC", root);
    (void)write_text_r(p, udc_file);
    snprintf(p, sizeof(p), "%s/config/usb_gadget/dijun/functions/acm.usb0/port_num", root);
    (void)write_text_r(p, "0\n");
    snprintf(p, sizeof(p), "%s/config/usb_gadget/dijun/functions/ffs.dijunhdc/ready", root);
    (void)write_text_r(p, "1\n");
    snprintf(p, sizeof(p), "%s/config/usb_gadget/dijun/configs/b.1", root);
    (void)mkdir_p_r(p);

    snprintf(tgt, sizeof(tgt), "%s/config/usb_gadget/dijun/functions/acm.usb0", root);
    snprintf(p, sizeof(p), "%s/config/usb_gadget/dijun/configs/b.1/acm.usb0", root);
    (void)symlink(tgt, p);

    if (with_ffs_link) {
        snprintf(tgt, sizeof(tgt), "%s/config/usb_gadget/dijun/functions/ffs.dijunhdc", root);
        snprintf(p, sizeof(p), "%s/config/usb_gadget/dijun/configs/b.1/ffs.dijunhdc", root);
        (void)symlink(tgt, p);
    }
    if (ep1_ready) {
        snprintf(p, sizeof(p), "%s/dev/usb-ffs/hdc/ep1", root);
        (void)write_text_r(p, "");
    }
    snprintf(p, sizeof(p), "%s/sys/class/power_supply/usb/online", root);
    (void)write_text_r(p, vbus_online ? "1\n" : "0\n");
    snprintf(p, sizeof(p), "%s/sys/class/power_supply/usb/real_type", root);
    (void)write_text_r(p, usb_type);
}

static void exhaust_3_retries(const char *root, struct r3f_usb_ctx *uctx, struct guard_state *gs) {
    char udc_p[640];
    snprintf(udc_p, sizeof(udc_p), "%s/config/usb_gadget/dijun/UDC", root);
    for (int i = 0; i < DIJUN_USB_GUARD_MAX_RETRIES; ++i) {
        (void)write_text_r(udc_p, "\n");
        bool rebound = false;
        for (int k = 0; k < 6 && !rebound; ++k) {
            uctx->now_ms += 40000ULL;
            uctx->uptime_ms += 40000ULL;
            rebound = r3f_poll_usb(root, uctx, gs);
        }
        CHECK_R(rebound, "exhaust retry step should rebind");
    }
    CHECK_R(gs->retries_in_episode == DIJUN_USB_GUARD_MAX_RETRIES, "retries_in_episode reached 3");
    (void)write_text_r(udc_p, "\n");
    uctx->now_ms += 60000ULL;
    uctx->uptime_ms += 60000ULL;
    CHECK_R(!r3f_poll_usb(root, uctx, gs), "4th steady-state poll capped at MAX_RETRIES=3");
}

static void test_usb_udc_guard_4c(const char *base_dir) {
    char root[512];
    snprintf(root, sizeof(root), "%s/usb_param", base_dir);
    (void)rm_tree_r(root);
    (void)mkdir_p_r(root);

    /* 1. default_read_usb_func_mode reads sys_usb_param and ignores musl_param decoy */
    write_param_ws(root, "u:object_r:musl_param:s0", "sys.usb.config=rndis");
    CHECK_R(default_read_usb_func_mode(NULL, root) == USB_FUNC_NONE,
            "musl_param decoy ignored -> defaults to USB_FUNC_NONE");

    write_param_ws(root, "u:object_r:sys_usb_param:s0", "sys.usb.config=mtp,hdc");
    CHECK_R(default_read_usb_func_mode(NULL, root) == USB_FUNC_MTP,
            "sys_usb_param sys.usb.config=mtp,hdc wins over musl_param");

    write_param_ws(root, "u:object_r:sys_usb_param:s0", "sys.usb.config=ptp");
    CHECK_R(default_read_usb_func_mode(NULL, root) == USB_FUNC_PTP,
            "sys_usb_param ptp");

    write_param_ws(root, "u:object_r:sys_usb_param:s0", "sys.usb.config=ncm,hdc");
    CHECK_R(default_read_usb_func_mode(NULL, root) == USB_FUNC_NCM,
            "sys_usb_param ncm");

    write_param_ws(root, "u:object_r:sys_usb_param:s0", "persist.sys.usb.config=rndis");
    CHECK_R(default_read_usb_func_mode(NULL, root) == USB_FUNC_RNDIS,
            "sys_usb_param persist.sys.usb.config=rndis");

    /* BUG15: empty sys.usb.config= must NOT shadow persist.sys.usb.config or public_persist */
    write_param_ws(root, "u:object_r:sys_usb_param:s0", "sys.usb.config=");
    {
        char pp_dir[640], pp_file[640];
        snprintf(pp_dir, sizeof(pp_dir), "%s/data/service/el1/startup/parameters", root);
        (void)mkdir_p_r(pp_dir);
        snprintf(pp_file, sizeof(pp_file), "%s/public_persist_parameters", pp_dir);
        (void)write_text_r(pp_file, "persist.sys.usb.config=mtp\n");
        CHECK_R(default_read_usb_func_mode(NULL, root) == USB_FUNC_MTP,
                "empty sys.usb.config= falls through to public_persist_parameters (BUG15)");
    }

    /* 2. Recovery edge A: host VBUS 0->1 & unplugged_idle reset MAX_RETRIES=3 */
    snprintf(root, sizeof(root), "%s/usb_edge_vbus", base_dir);
    setup_usb_mock_root(root, 1, 1, "default\n", "\n", 1, "SDP\n");
    write_param_ws(root, "u:object_r:developtools_hdc_auth_param:s0", "persist.hdc.mode.usb=enable");
    struct r3f_usb_ctx uctx = { 20000ULL, 20000ULL, 1 };
    struct guard_state gs;
    memset(&gs, 0, sizeof(gs));
    exhaust_3_retries(root, &uctx, &gs);

    char vbus_p[640], state_p[640], udc_p[640], type_p[640];
    snprintf(vbus_p, sizeof(vbus_p), "%s/sys/class/power_supply/usb/online", root);
    snprintf(state_p, sizeof(state_p), "%s/sys/class/udc/%s/state", root, R3F_UDC_NAME);
    snprintf(udc_p, sizeof(udc_p), "%s/config/usb_gadget/dijun/UDC", root);
    snprintf(type_p, sizeof(type_p), "%s/sys/class/power_supply/usb/real_type", root);

    /* Unplug edge with bound UDC resets budget cleanly without extra pulse (healthy_unplugged) */
    (void)write_text_r(udc_p, R3F_UDC_NAME "\n");
    (void)write_text_r(vbus_p, "0\n");
    (void)write_text_r(state_p, "not attached\n");
    uctx.now_ms += 1000ULL; uctx.uptime_ms += 1000ULL;
    CHECK_R(!r3f_poll_usb(root, &uctx, &gs) && gs.retries_in_episode == 0,
            "unplugged_idle (bound) resets retry budget without spurious pulse");

    /* Steady unplugged (no new edge) with exhausted budget MUST NOT spin infinitely */
    gs.retries_in_episode = DIJUN_USB_GUARD_MAX_RETRIES;
    (void)write_text_r(udc_p, "\n");
    uctx.now_ms += 60000ULL; uctx.uptime_ms += 60000ULL;
    CHECK_R(!r3f_poll_usb(root, &uctx, &gs) && gs.retries_in_episode == DIJUN_USB_GUARD_MAX_RETRIES,
            "steady unplugged stays capped at MAX_RETRIES=3 (protects deep sleep)");

    /* Unplug edge (1->0) with empty UDC resets budget and re-arms gadget once */
    gs.last_vbus = 1;
    gs.retries_in_episode = DIJUN_USB_GUARD_MAX_RETRIES;
    uctx.now_ms += 60000ULL; uctx.uptime_ms += 60000ULL;
    CHECK_R(r3f_poll_usb(root, &uctx, &gs) && gs.retries_in_episode == 1,
            "unplug edge (1->0) resets budget and re-arms unbound gadget once");

    /* Direct host VBUS 0->1 resets exhausted budget and instantly rebinds */
    gs.retries_in_episode = DIJUN_USB_GUARD_MAX_RETRIES;
    gs.last_vbus = 0;
    gs.last_attached = 1;
    (void)write_text_r(vbus_p, "1\n");
    (void)write_text_r(state_p, "default\n");
    (void)write_text_r(udc_p, "\n");
    uctx.now_ms += 500ULL; uctx.uptime_ms += 500ULL;
    CHECK_R(r3f_poll_usb(root, &uctx, &gs) && gs.retries_in_episode == 1,
            "host VBUS 0->1 resets and instantly rebinds");

    /* 3. Recovery edge B: not attached -> addressed (attach rise) */
    gs.retries_in_episode = DIJUN_USB_GUARD_MAX_RETRIES;
    gs.last_vbus = 1;
    gs.last_attached = 0;
    (void)write_text_r(state_p, "addressed\n");
    (void)write_text_r(udc_p, "\n");
    uctx.now_ms += 500ULL; uctx.uptime_ms += 500ULL;
    CHECK_R(r3f_poll_usb(root, &uctx, &gs) && gs.retries_in_episode == 1,
            "attach rise resets and instantly rebinds");

    /* 4. Recovery edge C: pure charger DCP/PD_PPS zero-pulse NOOP, leaving resets budget */
    (void)write_text_r(type_p, "DCP\n");
    (void)write_text_r(state_p, "not attached\n");
    (void)write_text_r(udc_p, "\n");
    uctx.now_ms += 1000ULL; uctx.uptime_ms += 1000ULL;
    CHECK_R(!r3f_poll_usb(root, &uctx, &gs), "pure charger DCP steady-state zero-pulse NOOP");

    gs.last_vbus = 0;
    uctx.now_ms += 1000ULL; uctx.uptime_ms += 1000ULL;
    CHECK_R(!r3f_poll_usb(root, &uctx, &gs), "pure charger DCP VBUS 0->1 zero-pulse NOOP");

    (void)write_text_r(type_p, "PD_PPS\n");
    uctx.now_ms += 1000ULL; uctx.uptime_ms += 1000ULL;
    CHECK_R(!r3f_poll_usb(root, &uctx, &gs), "pure charger PD_PPS zero-pulse NOOP");

    gs.retries_in_episode = DIJUN_USB_GUARD_MAX_RETRIES;
    (void)write_text_r(type_p, "SDP\n");
    (void)write_text_r(state_p, "default\n");
    (void)write_text_r(udc_p, "\n");
    uctx.now_ms += 500ULL; uctx.uptime_ms += 500ULL;
    CHECK_R(r3f_poll_usb(root, &uctx, &gs) && gs.retries_in_episode == 1,
            "leaving pure_charger resets and rebinds");

    /* 5. Recovery edge D: persist.hdc.mode.usb 0->1 with ffs present (0ms instant) */
    write_param_ws(root, "u:object_r:developtools_hdc_auth_param:s0", "persist.hdc.mode.usb=disable");
    uctx.now_ms += 1000ULL; uctx.uptime_ms += 1000ULL;
    (void)r3f_poll_usb(root, &uctx, &gs);

    char ffs_lnk[640], ffs_tgt[640];
    snprintf(ffs_tgt, sizeof(ffs_tgt), "%s/config/usb_gadget/dijun/functions/ffs.dijunhdc", root);
    snprintf(ffs_lnk, sizeof(ffs_lnk), "%s/config/usb_gadget/dijun/configs/b.1/ffs.dijunhdc", root);
    (void)symlink(ffs_tgt, ffs_lnk);
    gs.retries_in_episode = DIJUN_USB_GUARD_MAX_RETRIES;
    (void)write_text_r(udc_p, "\n");
    write_param_ws(root, "u:object_r:developtools_hdc_auth_param:s0", "persist.hdc.mode.usb=enable");
    uctx.now_ms += 100ULL; uctx.uptime_ms += 100ULL;
    CHECK_R(r3f_poll_usb(root, &uctx, &gs) && gs.retries_in_episode == 1,
            "hdc 0->1 with ffs resets and instant rebinds");

    /* 6. Recovery edge E: persist.hdc.mode.usb 0->1 WITHOUT ffs preserves 1500ms debounce */
    write_param_ws(root, "u:object_r:developtools_hdc_auth_param:s0", "persist.hdc.mode.usb=disable");
    uctx.now_ms += 1000ULL; uctx.uptime_ms += 1000ULL;
    (void)r3f_poll_usb(root, &uctx, &gs);
    (void)unlink(ffs_lnk);
    gs.retries_in_episode = DIJUN_USB_GUARD_MAX_RETRIES;
    (void)write_text_r(udc_p, R3F_UDC_NAME "\n");
    (void)write_text_r(state_p, "configured\n");
    write_param_ws(root, "u:object_r:developtools_hdc_auth_param:s0", "persist.hdc.mode.usb=enable");
    uctx.now_ms += 200ULL; uctx.uptime_ms += 200ULL;
    CHECK_R(!r3f_poll_usb(root, &uctx, &gs) && gs.retries_in_episode == 0,
            "hdc 0->1 without ffs resets budget and holds 1500ms debounce");
    uctx.now_ms += 1600ULL; uctx.uptime_ms += 1600ULL;
    CHECK_R(r3f_poll_usb(root, &uctx, &gs),
            "hdc 0->1 without ffs rebinds after >=1500ms debounce");

    /* 7. BUG12: Cold-boot ep1_ready 0->1 after MAX_RETRIES=3 resets budget & rebinds */
    {
        char ep1_p[640];
        snprintf(ep1_p, sizeof(ep1_p), "%s/dev/usb-ffs/hdc/ep1", root);
        (void)symlink(ffs_tgt, ffs_lnk);
        (void)unlink(ep1_p);
        (void)write_text_r(vbus_p, "1\n");
        (void)write_text_r(type_p, "SDP\n");
        (void)write_text_r(state_p, "default\n");
        (void)write_text_r(udc_p, "\n");
        gs.last_ep1_ready = false;
        gs.last_vbus = 1;
        gs.last_attached = true;
        gs.retries_in_episode = DIJUN_USB_GUARD_MAX_RETRIES;
        uctx.now_ms += 1000ULL; uctx.uptime_ms += 1000ULL;
        CHECK_R(!r3f_poll_usb(root, &uctx, &gs), "capped before ep1 appears");
        (void)write_text_r(ep1_p, "");
        uctx.now_ms += 100ULL; uctx.uptime_ms += 100ULL;
        CHECK_R(r3f_poll_usb(root, &uctx, &gs) && gs.retries_in_episode == 1,
                "ep1_ready 0->1 resets exhausted budget & instant rebinds (BUG12)");
    }

    /* 8. BUG13: VBUS -1 -> 1 rising edge resets exhausted budget */
    gs.retries_in_episode = DIJUN_USB_GUARD_MAX_RETRIES;
    gs.last_vbus = -1;
    gs.last_attached = true;
    (void)write_text_r(vbus_p, "1\n");
    (void)write_text_r(state_p, "default\n");
    (void)write_text_r(udc_p, "\n");
    uctx.now_ms += 100ULL; uctx.uptime_ms += 100ULL;
    CHECK_R(r3f_poll_usb(root, &uctx, &gs) && gs.retries_in_episode == 1,
            "VBUS -1 -> 1 resets exhausted budget (BUG13)");

    /* 9. BUG14: vbus=0 with state=suspended must NOT trigger spurious host_attach_rise;
     * unplugging through state=unknown still resets exhausted budget. */
    gs.retries_in_episode = DIJUN_USB_GUARD_MAX_RETRIES;
    gs.last_vbus = 0;
    gs.last_attached = false;
    (void)write_text_r(vbus_p, "0\n");
    (void)write_text_r(state_p, "suspended\n");
    (void)write_text_r(udc_p, "\n");
    uctx.now_ms += 1000ULL; uctx.uptime_ms += 1000ULL;
    CHECK_R(!r3f_poll_usb(root, &uctx, &gs) &&
            gs.retries_in_episode == DIJUN_USB_GUARD_MAX_RETRIES,
            "vbus=0 suspended does NOT fire spurious host_attach_rise (BUG14a)");

    gs.retries_in_episode = DIJUN_USB_GUARD_MAX_RETRIES;
    gs.last_vbus = 1;
    gs.last_attached = true;
    (void)write_text_r(vbus_p, "0\n");
    (void)write_text_r(state_p, "unknown\n");
    (void)write_text_r(udc_p, R3F_UDC_NAME "\n");
    uctx.now_ms += 1000ULL; uctx.uptime_ms += 1000ULL;
    (void)r3f_poll_usb(root, &uctx, &gs);
    CHECK_R(gs.retries_in_episode == 0,
            "unplug edge via state=unknown resets exhausted budget (BUG14b)");
}

int main(int argc, char **argv) {
    char abs_parent[PATH_MAX];
    const char *base_parent = NULL;
    if (argc > 1 && argv[1][0]) {
        if (argv[1][0] == '/') {
            base_parent = argv[1];
        } else if (realpath(argv[1], abs_parent) != NULL) {
            base_parent = abs_parent;
        } else {
            fprintf(stderr, "realpath(%s) failed\n", argv[1]);
            return 2;
        }
    } else {
        if (getcwd(abs_parent, sizeof(abs_parent)) == NULL) {
            fprintf(stderr, "getcwd failed\n");
            return 2;
        }
        base_parent = abs_parent;
    }
    char work[512];
    int wn = snprintf(work, sizeof(work), "%s/r3f_cu_%d", base_parent, (int)getpid());
    if (wn <= 0 || (size_t)wn >= sizeof(work)) {
        fprintf(stderr, "work path too long\n");
        return 2;
    }
    (void)rm_tree_r(work);
    if (mkdir_p_r(work) != 0) {
        fprintf(stderr, "mkdir %s failed\n", work);
        return 2;
    }

    int fd_before = count_open_fds_r();
    test_ctrl_and_log_agent_3db(work);
    test_usb_udc_guard_4c(work);
    (void)rm_tree_r(work);
    int fd_after = count_open_fds_r();
    int fd_delta = fd_after - fd_before;
    CHECK_R(fd_delta == 0, "zero fd leak");

    printf("FIX_R3_SEC_F_CTRL_USB_PASS=%d FAIL=%d fd_delta=%d\n", g_pass, g_fail, fd_delta);
    return (g_fail == 0) ? 0 : 1;
}
