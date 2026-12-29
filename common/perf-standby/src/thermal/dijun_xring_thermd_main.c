/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_xring_thermd_main.c -- XRING O1 Multi-Domain Thermal Governor CLI & Daemon Entry
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_thermd_core.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop_requested = 0;
static int g_sig_pipe[2] = { -1, -1 };

static void on_term_signal(int sig)
{
    (void)sig;
    g_stop_requested = 1;
    if (g_sig_pipe[1] >= 0) {
        uint8_t b = 1U;
        ssize_t w = write(g_sig_pipe[1], &b, 1U);
        (void)w;
    }
}

static void print_usage(void)
{
    printf(
        "Usage: dijun_xring_thermd [OPTIONS]\n"
        "  --version               Print build identity and exit 0\n"
        "  --help, -h              Print this help and exit 0\n"
        "  --dry-run               Compute ceilings without writing sysfs/status\n"
        "  --once                  Run one immediate cycle and exit\n"
        "  --status                Print live status snapshot (read-only unless combined with --once)\n"
        "  --verbose               Mirror log lines to stderr\n"
        "  --sysfs-root <dir>      Injectable root directory for offline testing\n"
        "  --interval-ms <ms>      Poll interval 50..10000 ms (default: 1000)\n"
        "  --standby-interval-ms <ms> Screen-off cool standby interval (default: 30000, 0=off)\n"
        "  --rise-debounce <n>     Consecutive samples before step-up (default: 2)\n"
        "  --clear-debounce <n>    Consecutive samples before step-down (default: 3)\n"
        "  --pid-file <path>       PID file path (default: %s)\n"
        "  --log <path>            Log file path (default: %s)\n"
        "  --status-file <path>    Status file path (default: %s)\n"
        "  --ceiling-file <path>   Shared DTPC-v1 ceiling path (default: %s)\n"
        "  --perf-status <path>    perf_daemon status path (default: %s)\n"
        "  --enable-gpu-cap        Enable GPU devfreq capping (default: on)\n"
        "  --no-gpu-cap            Disable GPU devfreq capping\n"
        "  --enable-npu-cap        Enable NPU devfreq 5-OPP capping (default: on)\n"
        "  --no-npu-cap            Disable NPU devfreq capping\n"
        "  --enable-ddr-cap        Enable DDR devfreq capping (default: on)\n"
        "  --no-ddr-cap            Disable DDR devfreq capping\n"
        "  --l05-watchdog          L0.5 >=92C Die / >=50C Skin hard watchdog (default: on)\n"
        "  --legacy-governor       Use legacy L1..L4 cooperative governor mode\n",
        DIJUN_THERMD_DEFAULT_PID,
        DIJUN_THERMD_DEFAULT_LOG,
        DIJUN_THERMD_DEFAULT_STATUS,
        DIJUN_THERMD_DEFAULT_CEILING,
        DIJUN_PERF_DEFAULT_STATUS);
}

static bool has_dotdot(const char *s)
{
    return (s == NULL) || (strstr(s, "..") != NULL);
}

static int open_perf_inotify_watch(const char *perf_status_path, const char **out_base_name)
{
    if (out_base_name) *out_base_name = NULL;
    if (!perf_status_path || perf_status_path[0] == '\0' || has_dotdot(perf_status_path)) {
        return -1;
    }
    const char *sl = strrchr(perf_status_path, '/');
    if (!sl || sl <= perf_status_path || sl[1] == '\0') {
        return -1;
    }
    char pdir[PATH_MAX];
    size_t dlen = (size_t)(sl - perf_status_path);
    if (dlen >= sizeof(pdir)) {
        return -1;
    }
    memcpy(pdir, perf_status_path, dlen);
    pdir[dlen] = '\0';
    int fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    if (inotify_add_watch(fd, pdir, IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE) < 0) {
        close(fd);
        return -1;
    }
    if (out_base_name) *out_base_name = sl + 1;
    return fd;
}

static int apply_rooted_defaults(dijun_thermd_config_t *cfg,
                                 bool custom_log, bool custom_pid,
                                 bool custom_status, bool custom_ceiling,
                                 bool custom_perf)
{
    if (cfg->sysfs_root[0] == '\0') {
        return 0;
    }
    if (!custom_log) {
        snprintf(cfg->log_path, sizeof(cfg->log_path), "%s%s", cfg->sysfs_root, DIJUN_THERMD_DEFAULT_LOG);
    }
    if (!custom_pid) {
        snprintf(cfg->pid_path, sizeof(cfg->pid_path), "%s%s", cfg->sysfs_root, DIJUN_THERMD_DEFAULT_PID);
    }
    if (!custom_status) {
        snprintf(cfg->status_path, sizeof(cfg->status_path), "%s%s", cfg->sysfs_root, DIJUN_THERMD_DEFAULT_STATUS);
    }
    if (!custom_ceiling) {
        snprintf(cfg->ceiling_path, sizeof(cfg->ceiling_path), "%s%s", cfg->sysfs_root, DIJUN_THERMD_DEFAULT_CEILING);
        snprintf(cfg->ceiling_mirror_path, sizeof(cfg->ceiling_mirror_path), "%s%s", cfg->sysfs_root, DIJUN_THERMD_MIRROR_CEILING);
    } else {
        cfg->ceiling_mirror_path[0] = '\0';
    }
    if (!custom_perf) {
        snprintf(cfg->perf_status_path, sizeof(cfg->perf_status_path), "%s%s", cfg->sysfs_root, DIJUN_PERF_DEFAULT_STATUS);
    }
    return 0;
}

int main(int argc, char **argv)
{
    /* Native 0644 file creation without ever calling fchmod() */
    umask(0022);

    dijun_thermd_config_t cfg;
    dijun_thermd_config_defaults(&cfg);

    bool status_mode = false;
    bool custom_log = false;
    bool custom_pid = false;
    bool custom_status = false;
    bool custom_ceiling = false;
    bool custom_perf = false;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--version") == 0) {
            printf("%s\n", DIJUN_THERMD_BUILD_ID);
            return 0;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage();
            return 0;
        } else if (strcmp(argv[i], "--dry-run") == 0) {
            cfg.dry_run = true;
        } else if (strcmp(argv[i], "--once") == 0) {
            cfg.once_mode = true;
        } else if (strcmp(argv[i], "--status") == 0) {
            status_mode = true;
        } else if (strcmp(argv[i], "--verbose") == 0) {
            cfg.verbose = true;
        } else if (strcmp(argv[i], "--enable-gpu-cap") == 0) {
            cfg.enable_gpu_cap = true;
        } else if (strcmp(argv[i], "--no-gpu-cap") == 0) {
            cfg.enable_gpu_cap = false;
        } else if (strcmp(argv[i], "--enable-npu-cap") == 0) {
            cfg.enable_npu_cap = true;
        } else if (strcmp(argv[i], "--no-npu-cap") == 0) {
            cfg.enable_npu_cap = false;
        } else if (strcmp(argv[i], "--enable-ddr-cap") == 0) {
            cfg.enable_ddr_cap = true;
        } else if (strcmp(argv[i], "--no-ddr-cap") == 0) {
            cfg.enable_ddr_cap = false;
        } else if (strcmp(argv[i], "--l05-watchdog") == 0) {
            cfg.l05_watchdog_mode = true;
        } else if (strcmp(argv[i], "--legacy-governor") == 0) {
            cfg.l05_watchdog_mode = false;
        } else if (strcmp(argv[i], "--sysfs-root") == 0 && i + 1 < argc) {
            const char *v = argv[++i];
            if (has_dotdot(v) || strlen(v) >= sizeof(cfg.sysfs_root)) {
                fprintf(stderr, "Invalid --sysfs-root\n");
                return 2;
            }
            if (strcmp(v, "/") != 0) {
                snprintf(cfg.sysfs_root, sizeof(cfg.sysfs_root), "%s", v);
            }
        } else if (strcmp(argv[i], "--interval-ms") == 0 && i + 1 < argc) {
            long iv = strtol(argv[++i], NULL, 10);
            if (iv < 50L) iv = 50L;
            if (iv > 10000L) iv = 10000L;
            cfg.interval_ms = (int)iv;
        } else if (strcmp(argv[i], "--standby-interval-ms") == 0 && i + 1 < argc) {
            long sv = strtol(argv[++i], NULL, 10);
            if (sv < 0L) sv = 0L;
            if (sv > 60000L) sv = 60000L;
            cfg.standby_interval_ms = (int)sv;
        } else if (strcmp(argv[i], "--rise-debounce") == 0 && i + 1 < argc) {
            long rv = strtol(argv[++i], NULL, 10);
            if (rv < 1L) rv = 1L;
            if (rv > 16L) rv = 16L;
            cfg.rise_debounce_ticks = (uint32_t)rv;
        } else if (strcmp(argv[i], "--clear-debounce") == 0 && i + 1 < argc) {
            long cv = strtol(argv[++i], NULL, 10);
            if (cv < 1L) cv = 1L;
            if (cv > 16L) cv = 16L;
            cfg.clear_debounce_ticks = (uint32_t)cv;
        } else if (strcmp(argv[i], "--pid-file") == 0 && i + 1 < argc) {
            const char *v = argv[++i];
            if (has_dotdot(v) || strlen(v) >= sizeof(cfg.pid_path)) {
                fprintf(stderr, "Invalid --pid-file\n");
                return 2;
            }
            snprintf(cfg.pid_path, sizeof(cfg.pid_path), "%s", v);
            custom_pid = true;
        } else if (strcmp(argv[i], "--log") == 0 && i + 1 < argc) {
            const char *v = argv[++i];
            if (has_dotdot(v) || strlen(v) >= sizeof(cfg.log_path)) {
                fprintf(stderr, "Invalid --log\n");
                return 2;
            }
            snprintf(cfg.log_path, sizeof(cfg.log_path), "%s", v);
            custom_log = true;
        } else if (strcmp(argv[i], "--status-file") == 0 && i + 1 < argc) {
            const char *v = argv[++i];
            if (has_dotdot(v) || strlen(v) >= sizeof(cfg.status_path)) {
                fprintf(stderr, "Invalid --status-file\n");
                return 2;
            }
            snprintf(cfg.status_path, sizeof(cfg.status_path), "%s", v);
            custom_status = true;
        } else if (strcmp(argv[i], "--ceiling-file") == 0 && i + 1 < argc) {
            const char *v = argv[++i];
            if (has_dotdot(v) || strlen(v) >= sizeof(cfg.ceiling_path)) {
                fprintf(stderr, "Invalid --ceiling-file\n");
                return 2;
            }
            snprintf(cfg.ceiling_path, sizeof(cfg.ceiling_path), "%s", v);
            cfg.ceiling_mirror_path[0] = '\0';
            custom_ceiling = true;
        } else if (strcmp(argv[i], "--perf-status") == 0 && i + 1 < argc) {
            const char *v = argv[++i];
            if (has_dotdot(v) || strlen(v) >= sizeof(cfg.perf_status_path)) {
                fprintf(stderr, "Invalid --perf-status\n");
                return 2;
            }
            snprintf(cfg.perf_status_path, sizeof(cfg.perf_status_path), "%s", v);
            custom_perf = true;
        } else {
            fprintf(stderr, "Unknown or incomplete arg: %s\n", argv[i]);
            return 2;
        }
    }

    (void)apply_rooted_defaults(&cfg, custom_log, custom_pid, custom_status, custom_ceiling, custom_perf);

    /* Standalone --status: read-only probe (never mutates sysfs or pidfile) */
    if (status_mode && !cfg.once_mode) {
        cfg.dry_run = true;
        cfg.once_mode = true;
    }

    dijun_thermd_ctx_t *ctx = (dijun_thermd_ctx_t *)calloc(1U, sizeof(dijun_thermd_ctx_t));
    if (!ctx) {
        return 1;
    }

    if (pipe(g_sig_pipe) == 0) {
        for (int k = 0; k < 2; ++k) {
            int fl = fcntl(g_sig_pipe[k], F_GETFL, 0);
            if (fl >= 0) {
                (void)fcntl(g_sig_pipe[k], F_SETFL, fl | O_NONBLOCK);
            }
            (void)fcntl(g_sig_pipe[k], F_SETFD, FD_CLOEXEC);
        }
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_term_signal;
    sigemptyset(&sa.sa_mask);
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)sigaction(SIGINT, &sa, NULL);
    (void)signal(SIGPIPE, SIG_IGN);

    if (dijun_thermd_init(ctx, &cfg) != 0) {
        free(ctx);
        if (g_sig_pipe[0] >= 0) close(g_sig_pipe[0]);
        if (g_sig_pipe[1] >= 0) close(g_sig_pipe[1]);
        return 1;
    }

    if (!cfg.once_mode) {
        dijun_thermd_write_pid_file(ctx);
    }

    int perf_inotify_fd = -1;
    const char *perf_base_name = NULL;
    if (!cfg.once_mode) {
        perf_inotify_fd = open_perf_inotify_watch(cfg.perf_status_path, &perf_base_name);
    }

    while (!g_stop_requested) {
        /* Pass 0ULL so thermd samples CLOCK_MONOTONIC strictly after reading perf_daemon.status */
        (void)dijun_thermd_step(ctx, 0ULL);
        uint64_t last_step_ms = dijun_thermd_monotonic_ms();
        if (status_mode) {
            char out[2048];
            size_t len = dijun_thermd_format_status(ctx, out, sizeof(out));
            if (len > 0U) {
                fwrite(out, 1U, len, stdout);
                fflush(stdout);
            }
        }
        if (cfg.once_mode || g_stop_requested) {
            break;
        }
        if (perf_inotify_fd < 0) {
            perf_inotify_fd = open_perf_inotify_watch(cfg.perf_status_path, &perf_base_name);
        }
        int sleep_ms = dijun_thermd_compute_sleep_ms(ctx);
        uint64_t deadline = last_step_ms + (uint64_t)sleep_ms;
        uint64_t first_ino_event_ms = 0ULL;
        uint64_t ino_wake_at = 0ULL;
        while (!g_stop_requested) {
            uint64_t cur_ms = dijun_thermd_monotonic_ms();
            uint64_t eff_deadline = deadline;
            if (ino_wake_at > 0ULL && ino_wake_at < eff_deadline) {
                eff_deadline = ino_wake_at;
            }
            if (cur_ms >= eff_deadline) {
                break;
            }
            uint64_t rem = eff_deadline - cur_ms;
            int wait_ms = (rem > 60000ULL) ? 60000 : (int)rem;
            struct pollfd pfds[2];
            nfds_t nfds = 0;
            int ino_idx = -1;
            if (g_sig_pipe[0] >= 0) {
                pfds[nfds].fd = g_sig_pipe[0];
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                nfds++;
            }
            if (perf_inotify_fd >= 0) {
                ino_idx = (int)nfds;
                pfds[nfds].fd = perf_inotify_fd;
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                nfds++;
            }
            if (nfds == 0) {
                struct timespec req;
                req.tv_sec = wait_ms / 1000;
                req.tv_nsec = (long)(wait_ms % 1000) * 1000000L;
                (void)nanosleep(&req, NULL);
                break;
            }
            int pr = poll(pfds, nfds, wait_ms);
            if (pr < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (pr == 0) {
                break;
            }
            if (g_sig_pipe[0] >= 0 && (pfds[0].revents & POLLIN) != 0) {
                break;
            }
            if (ino_idx >= 0 && (pfds[ino_idx].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                close(perf_inotify_fd);
                perf_inotify_fd = -1;
                break;
            }
            if (ino_idx >= 0 && (pfds[ino_idx].revents & POLLIN) != 0) {
                char ibuf[1024] __attribute__((aligned(__alignof__(struct inotify_event))));
                bool relevant = false;
                bool watch_lost = false;
                ssize_t nr;
                while ((nr = read(perf_inotify_fd, ibuf, sizeof(ibuf))) > 0) {
                    size_t off = 0U;
                    while (off + sizeof(struct inotify_event) <= (size_t)nr) {
                        const struct inotify_event *ev =
                            (const struct inotify_event *)(const void *)(ibuf + off);
                        size_t step = sizeof(struct inotify_event) + (size_t)ev->len;
                        if (step == 0U || off + step > (size_t)nr) break;
                        if ((ev->mask & IN_IGNORED) != 0U) {
                            watch_lost = true;
                        }
                        if (ev->len > 0U && perf_base_name &&
                            strcmp(ev->name, perf_base_name) == 0) {
                            relevant = true;
                        }
                        off += step;
                    }
                }
                if (watch_lost) {
                    close(perf_inotify_fd);
                    perf_inotify_fd = -1;
                    break;
                }
                if (relevant) {
                    uint64_t ev_now_ms = dijun_thermd_monotonic_ms();
                    if (first_ino_event_ms == 0ULL) {
                        first_ino_event_ms = ev_now_ms;
                    }
                    ino_wake_at = dijun_thermd_compute_inotify_wake_ms(
                        ev_now_ms, last_step_ms, first_ino_event_ms, deadline);
                    if (ev_now_ms >= ino_wake_at) {
                        break;
                    }
                }
            }
        }
    }

    if (perf_inotify_fd >= 0) {
        close(perf_inotify_fd);
        perf_inotify_fd = -1;
    }

    if (!cfg.once_mode) {
        dijun_thermd_restore_baselines(ctx);
        dijun_thermd_remove_pid_file(ctx);
    }

    dijun_thermd_destroy(ctx);
    free(ctx);

    if (g_sig_pipe[0] >= 0) {
        close(g_sig_pipe[0]);
        g_sig_pipe[0] = -1;
    }
    if (g_sig_pipe[1] >= 0) {
        close(g_sig_pipe[1]);
        g_sig_pipe[1] = -1;
    }
    return 0;
}
