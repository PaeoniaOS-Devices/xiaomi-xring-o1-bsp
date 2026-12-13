/* SPDX-License-Identifier: Apache-2.0
 * dijun_rekernel_unfreeze_main.c - Entry point for the sole unified
 * /dev/dijun_rekernel_hmos 16GB freeze-keepalive unfreeze consumer.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_rekernel_unfreeze.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_stop_efd = -1;

__attribute__((used))
static const char kRekernelUnfreezeAnchor[] = "mod11-w6-dijun-rekernel-unfreeze-v1-20261206";

static void on_rk_term_sig(int sig) {
    (void)sig;
    int efd = __atomic_load_n(&g_stop_efd, __ATOMIC_ACQUIRE);
    if (efd >= 0) {
        uint64_t one = 1ULL;
        ssize_t w = write(efd, &one, sizeof(one));
        (void)w;
    }
}

static void print_rk_usage(const char *prog) {
    fprintf(stderr,
            "Usage: %s [options]\n"
            "  --dev <PATH>          Re-Kernel misc device (default /dev/dijun_rekernel_hmos)\n"
            "  --proc-root <DIR>     Procfs root (default /proc)\n"
            "  --cgroup-root <DIR>   Add/override cgroup root (repeatable; default /dev/frz + /sys/fs/cgroup)\n"
            "  --thaw-async          Also thaw on oneway/async binder events\n"
            "  --status-only         Print architecture & Binder-only v1.1-opt4 scope JSON and exit\n"
            "  --version             Print version and exit\n",
            prog);
}

int main(int argc, char **argv) {
    umask(0022);
    signal(SIGPIPE, SIG_IGN);

    dijun_rk_unfreeze_cfg_t cfg;
    dijun_rk_unfreeze_cfg_defaults(&cfg);
    int custom_roots = 0;
    int status_only = 0;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--version") == 0) {
            printf("dijun_rekernel_unfreeze 1.0.0 (%s)\n", kRekernelUnfreezeAnchor);
            return 0;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_rk_usage(argv[0]);
            return 0;
        } else if (strcmp(argv[i], "--status-only") == 0) {
            status_only = 1;
        } else if (strcmp(argv[i], "--dev") == 0 && i + 1 < argc) {
            snprintf(cfg.dev_path, sizeof(cfg.dev_path), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--proc-root") == 0 && i + 1 < argc) {
            snprintf(cfg.proc_root, sizeof(cfg.proc_root), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--cgroup-root") == 0 && i + 1 < argc) {
            if (!custom_roots) {
                cfg.cgroup_root_count = 0U;
                custom_roots = 1;
            }
            if (cfg.cgroup_root_count < DIJUN_RK_UNFREEZE_MAX_ROOTS) {
                snprintf(cfg.cgroup_roots[cfg.cgroup_root_count],
                         sizeof(cfg.cgroup_roots[0]), "%s", argv[++i]);
                cfg.cgroup_root_count++;
            } else {
                ++i;
            }
        } else if (strcmp(argv[i], "--thaw-async") == 0) {
            cfg.thaw_async_oneway = 1;
        } else {
            fprintf(stderr, "Unknown argument: %s\n", argv[i]);
            print_rk_usage(argv[0]);
            return 2;
        }
    }

    if (status_only) {
        printf("{\"ok\":true,\"consumer\":\"dijun_rekernel_unfreeze\",\"single_consumer\":true,"
               "\"dev\":\"%s\",\"read_buf_bytes\":%u,"
               "\"kernel_kmod_version\":\"1.1-opt4\",\"events_scope\":\"binder_only_v1.1_opt4\","
               "\"signal_hook_active\":false}\n",
               cfg.dev_path, (unsigned)DIJUN_RK_UNFREEZE_READ_CAP);
        return 0;
    }

    int stop_efd = eventfd(0U, EFD_NONBLOCK | EFD_CLOEXEC);
    if (stop_efd < 0) return 1;
    __atomic_store_n(&g_stop_efd, stop_efd, __ATOMIC_RELEASE);

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_rk_term_sig;
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)sigaction(SIGINT, &sa, NULL);

    dijun_rk_stats_t stats;
    memset(&stats, 0, sizeof(stats));
    int rc = dijun_rk_run_loop(&cfg, -1, stop_efd, &stats);

    __atomic_store_n(&g_stop_efd, -1, __ATOMIC_RELEASE);
    close(stop_efd);
    return (rc == 0) ? 0 : 1;
}
