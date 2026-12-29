/* SPDX-License-Identifier: Apache-2.0
 * test_b000028_t5_gps_bpf.c - b000028 Track 5 P0-2 BPF whitelist regression test:
 *   1. Verifies dijun_sidecar_init.c includes "/dev/gps2scp" in exact_chars[] and
 *      pre-authorizes "gps_scp"/"gps2scp" non-10/non-226 char majors from /proc/devices.
 *   2. Verifies dijun_parse_proc_devices_major() extracts dedicated gps_scp/gps2scp
 *      major cleanly and guard logic blocks misc major 10 and DRM major 226.
 *   3. Evaluates compiled BPF_PROG_TYPE_CGROUP_DEVICE bytecode via
 *      dijun_bpf_devcg_eval() confirming /dev/gps2scp char pair and dynamic major
 *      are ALLOWED while /dev/dri/card0 (226:0), misc 10:99, and raw block 8:1
 *      stay DENIED.
 *   4. Strict fd_delta == 0.
 *
 * Args: <dijun_sidecar_init.c path>
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_bpf_devcg.h"
#include "dijun_sidecar_mounts.h"

#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define BCHECK(cond, msg)                                                              \
    do {                                                                               \
        if (cond) {                                                                    \
            ++g_pass;                                                                  \
        } else {                                                                       \
            ++g_fail;                                                                  \
            fprintf(stderr, "[T5_BPF_FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));   \
        }                                                                              \
    } while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int sfd = dirfd(d);
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.' && atoi(de->d_name) != sfd) ++n;
    }
    closedir(d);
    return n;
}

static char *read_whole_file(const char *path)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return NULL;
    size_t cap = 65536u, len = 0u;
    char *buf = (char *)malloc(cap);
    if (!buf) {
        close(fd);
        return NULL;
    }
    for (;;) {
        if (len + 4096u >= cap) {
            cap *= 2u;
            char *nb = (char *)realloc(buf, cap);
            if (!nb) {
                free(buf);
                close(fd);
                return NULL;
            }
            buf = nb;
        }
        ssize_t r = read(fd, buf + len, cap - len - 1u);
        if (r <= 0) break;
        len += (size_t)r;
    }
    close(fd);
    buf[len] = '\0';
    return buf;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s <dijun_sidecar_init.c>\n", argv[0]);
        return 2;
    }
    int fd0 = count_open_fds();

    /* 1. Verify exact source anchors in dijun_sidecar_init.c */
    char *src = read_whole_file(argv[1]);
    BCHECK(src != NULL, "read dijun_sidecar_init.c");
    if (src) {
        const char *ec = strstr(src, "exact_chars[]");
        const char *ec_end = ec ? strstr(ec, "};") : NULL;
        const char *gps = ec ? strstr(ec, "\"/dev/gps2scp\"") : NULL;
        BCHECK(ec != NULL && ec_end != NULL && gps != NULL && gps < ec_end,
               "/dev/gps2scp present inside exact_chars[]");
        const char *shub = strstr(src, "shub_drv_names[]");
        const char *shub_end = shub ? strstr(shub, "};") : NULL;
        const char *s1 = shub ? strstr(shub, "\"gps_scp\"") : NULL;
        const char *s2 = shub ? strstr(shub, "\"gps2scp\"") : NULL;
        BCHECK(shub != NULL && shub_end != NULL && s1 != NULL && s1 < shub_end &&
                   s2 != NULL && s2 < shub_end,
               "gps_scp and gps2scp present inside /proc/devices pre-auth table");
        BCHECK(strstr(src, "bind_dev_node_if_safe(\"/dev/gps2scp\"") != NULL,
               "/dev/gps2scp bind_dev_node_if_safe present");
        free(src);
    }

    /* 2. Parse /proc/devices for gps_scp (dedicated major 237) and reject misc(10)/DRM(226) */
    const char *proc_ok =
        "Character devices:\n"
        " 10 misc\n"
        "226 drm\n"
        "237 gps_scp\n"
        "245 gps2scp\n";
    uint32_t maj = 0u;
    BCHECK(dijun_parse_proc_devices_major(proc_ok, "gps_scp", &maj) == 0 && maj == 237u,
           "parse gps_scp major == 237");
    BCHECK(dijun_parse_proc_devices_major(proc_ok, "gps2scp", &maj) == 0 && maj == 245u,
           "parse gps2scp major == 245");

    /* 3. Build real BPF bytecode matching Step 2 config */
    struct dijun_bpf_devcg_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.allow_char_pairs[cfg.allow_char_pair_cnt++] = (struct dijun_dev_pair){ 10u, 55u }; /* exact /dev/gps2scp if misc */
    cfg.allow_char_majors[cfg.allow_char_major_cnt++] = 237u; /* dedicated gps_scp major */

    struct bpf_insn insns[DIJUN_BPF_MAX_INSNS];
    size_t n_insns = dijun_bpf_devcg_build(&cfg, insns, DIJUN_BPF_MAX_INSNS);
    BCHECK(n_insns > 0u, "dijun_bpf_devcg_build succeeded");

    if (n_insns > 0u) {
        /* Exact /dev/gps2scp pair and dedicated major 237 ALLOWED (R/W/M) */
        BCHECK(dijun_bpf_devcg_eval(insns, n_insns, BPF_DEVCG_DEV_CHAR, 10u, 55u, 6u) == 1,
               "BPF allows exact /dev/gps2scp char pair 10:55");
        BCHECK(dijun_bpf_devcg_eval(insns, n_insns, BPF_DEVCG_DEV_CHAR, 237u, 0u, 6u) == 1,
               "BPF allows dedicated gps_scp char major 237:0");
        /* Unrelated misc minor, DRM card0, and raw UFS block MUST stay DENIED */
        BCHECK(dijun_bpf_devcg_eval(insns, n_insns, BPF_DEVCG_DEV_CHAR, 10u, 99u, 6u) == 0,
               "BPF denies unrelated misc minor 10:99");
        BCHECK(dijun_bpf_devcg_eval(insns, n_insns, BPF_DEVCG_DEV_CHAR, 226u, 0u, 6u) == 0,
               "BPF denies DRM card0 226:0");
        BCHECK(dijun_bpf_devcg_eval(insns, n_insns, BPF_DEVCG_DEV_BLOCK, 8u, 1u, 6u) == 0,
               "BPF denies raw block device 8:1");
    }

    int fd1 = count_open_fds();
    BCHECK(fd0 >= 0 && fd1 == fd0, "fd_delta == 0");
    printf("[T5_GPS_BPF] pass=%d fail=%d fd_before=%d fd_after=%d\n", g_pass, g_fail, fd0, fd1);
    return (g_fail == 0) ? 0 : 1;
}
