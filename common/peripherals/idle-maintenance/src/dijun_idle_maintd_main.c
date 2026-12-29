/* SPDX-License-Identifier: Apache-2.0 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_idle_maint.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop = 0;
static volatile sig_atomic_t g_stop_fd = -1;

static void on_sig(int sig)
{
    int saved_errno = errno;
    (void)sig;
    g_stop = 1;
    int fd = (int)g_stop_fd;
    if (fd >= 0) {
        const char b = 'S';
        (void)write(fd, &b, 1u);
    }
    errno = saved_errno;
}

static int daemon_sample_cb(const DijunImConfig *cfg, DijunImTelemetry *out,
                            char *diag, size_t diag_cap, void *user)
{
    (void)user;
    if (g_stop) {
        return -ECANCELED;
    }
    return dijun_im_sample_telemetry(cfg, out, diag, diag_cap);
}

static size_t bounded_arg_len(const char *s, size_t max_len)
{
    size_t n = 0u;
    if (!s) {
        return 0u;
    }
    while (n <= max_len && s[n] != '\0') {
        ++n;
    }
    return n;
}

static bool arg_copy_strict(char *dst, size_t cap, const char *src)
{
    size_t n = bounded_arg_len(src, cap - 1u);
    if (n == 0u || n >= cap) {
        return false;
    }
    for (size_t i = 0u; i < n; ++i) {
        unsigned char c = (unsigned char)src[i];
        if (c < 0x20u || c == 0x7Fu) {
            return false;
        }
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
    return true;
}

static uint64_t daemon_mono_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0 || ts.tv_sec < 0 || ts.tv_nsec < 0) {
        return 0u;
    }
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void print_usage(void)
{
    static const char msg[] =
        "Usage: dijun_idle_maintd [--config <path>] [--socket <path>] "
        "[--sysroot <path>] [--check-config] [--once]\n";
    (void)write(STDERR_FILENO, msg, sizeof(msg) - 1u);
}

int main(int argc, char **argv)
{
    DijunImConfig cfg;
    dijun_im_config_defaults(&cfg);

    char cfg_path[DIJUN_IM_PATH_MAX];
    cfg_path[0] = '\0';
    char cli_sock[DIJUN_IM_SOCK_PATH_MAX];
    cli_sock[0] = '\0';
    char cli_sysroot[DIJUN_IM_PATH_MAX];
    cli_sysroot[0] = '\0';
    bool check_only = false;
    bool run_once = false;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--check-config") == 0) {
            check_only = true;
        } else if (strcmp(argv[i], "--once") == 0) {
            run_once = true;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage();
            return 0;
        } else if (strcmp(argv[i], "--config") == 0) {
            if (i + 1 >= argc || !arg_copy_strict(cfg_path, sizeof(cfg_path), argv[++i])) {
                return 2;
            }
        } else if (strcmp(argv[i], "--socket") == 0) {
            if (i + 1 >= argc || !arg_copy_strict(cli_sock, sizeof(cli_sock), argv[++i])) {
                return 2;
            }
        } else if (strcmp(argv[i], "--sysroot") == 0) {
            if (i + 1 >= argc || !arg_copy_strict(cli_sysroot, sizeof(cli_sysroot), argv[++i])) {
                return 2;
            }
        } else {
            print_usage();
            return 2;
        }
    }

    char err[DIJUN_IM_DIAG_MAX];
    err[0] = '\0';
    if (cfg_path[0] != '\0') {
        int rc = dijun_im_config_load_file(cfg_path, &cfg, err, sizeof(err));
        if (rc != 0) {
            char line[320];
            int n = snprintf(line, sizeof(line), "config load failed rc=%d: %s\n", rc, err);
            if (n > 0) {
                size_t wn = (n < (int)sizeof(line)) ? (size_t)n : sizeof(line) - 1u;
                (void)write(STDERR_FILENO, line, wn);
            }
            return 2;
        }
    }
    if (cli_sock[0] != '\0') {
        if (!arg_copy_strict(cfg.socket_path, sizeof(cfg.socket_path), cli_sock)) {
            return 2;
        }
    }
    if (cli_sysroot[0] != '\0') {
        if (!arg_copy_strict(cfg.sysroot, sizeof(cfg.sysroot), cli_sysroot)) {
            return 2;
        }
    }

    if (dijun_im_config_validate(&cfg, err, sizeof(err)) != 0) {
        char line[320];
        int n = snprintf(line, sizeof(line), "config invalid: %s\n", err);
        if (n > 0) {
            size_t wn = (n < (int)sizeof(line)) ? (size_t)n : sizeof(line) - 1u;
            (void)write(STDERR_FILENO, line, wn);
        }
        return 2;
    }

    if (check_only) {
        static const char ok[] = "idle_maintd config OK\n";
        (void)write(STDOUT_FILENO, ok, sizeof(ok) - 1u);
        return 0;
    }

    DijunImOps ops;
    memset(&ops, 0, sizeof(ops));
    ops.sample_telemetry = daemon_sample_cb;

    DijunImCtx *ctx = dijun_im_create(&cfg, &ops);
    if (!ctx) {
        return 1;
    }

    if (run_once) {
        DijunImTelemetry tel;
        char tdiag[DIJUN_IM_DIAG_MAX];
        int src = dijun_im_sample_telemetry(&cfg, &tel, tdiag, sizeof(tdiag));
        if (src != 0) {
            dijun_im_destroy(ctx);
            return 1;
        }
        (void)dijun_im_step(ctx, &tel, daemon_mono_ms());
        DijunImStatus st;
        dijun_im_get_status(ctx, &st);
        char line[384];
        int n = snprintf(line, sizeof(line),
                         "state=%s gates=0x%x reasons=0x%x fbo_rc=%d cld_rc=%d aa_rc=%d pf_rc=%d diag=%s\n",
                         dijun_im_state_name(st.state),
                         (unsigned)st.gate_mask,
                         (unsigned)st.last_reason_mask,
                         (int)st.last_fbo_rc,
                         (int)st.last_cld_rc,
                         (int)st.last_antiaging_rc,
                         (int)st.last_prefetch_rc,
                         st.last_diag);
        if (n > 0) {
            size_t wn = (n < (int)sizeof(line)) ? (size_t)n : sizeof(line) - 1u;
            (void)write(STDOUT_FILENO, line, wn);
        }
        dijun_im_destroy(ctx);
        return 0;
    }

    int uerr = 0;
    DijunImUdsServer *srv = dijun_im_uds_server_open(cfg.socket_path, ctx, &uerr);
    if (!srv) {
        char line[128];
        int n = snprintf(line, sizeof(line), "uds open failed rc=%d\n", uerr);
        if (n > 0) {
            size_t wn = (n < (int)sizeof(line)) ? (size_t)n : sizeof(line) - 1u;
            (void)write(STDERR_FILENO, line, wn);
        }
        dijun_im_destroy(ctx);
        return 1;
    }

    /* Install stop_fd BEFORE installing signal handlers so SIGTERM wakes poll() immediately */
    g_stop_fd = (sig_atomic_t)dijun_im_uds_server_stop_fd(srv);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sig;
    (void)sigemptyset(&sa.sa_mask);
    (void)sigaction(SIGINT, &sa, NULL);
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)signal(SIGPIPE, SIG_IGN);

    uint64_t next_sample_ms = 0u;
    while (!g_stop) {
        uint64_t now_ms = daemon_mono_ms();
        if (now_ms >= next_sample_ms) {
            DijunImTelemetry tel;
            char tdiag[DIJUN_IM_DIAG_MAX];
            if (dijun_im_sample_telemetry(&cfg, &tel, tdiag, sizeof(tdiag)) == 0 && !g_stop) {
                (void)dijun_im_step(ctx, &tel, now_ms);
            }
            next_sample_ms = now_ms + (uint64_t)cfg.poll_interval_ms;
        }
        if (g_stop) {
            break;
        }
        int wait_ms = 100;
        if (next_sample_ms > now_ms && (next_sample_ms - now_ms) < (uint64_t)wait_ms) {
            wait_ms = (int)(next_sample_ms - now_ms);
        }
        int src = dijun_im_uds_server_serve_one(srv, wait_ms);
        if (src == -ECANCELED) {
            break;
        }
    }

    g_stop_fd = -1;
    dijun_im_request_cancel(ctx);
    dijun_im_uds_server_close(srv);
    dijun_im_destroy(ctx);
    return 0;
}
