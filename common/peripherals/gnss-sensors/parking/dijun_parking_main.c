/* SPDX-License-Identifier: Apache-2.0
 * dijun_parking_main.c - Entry point for dijun_parking_detector (OHOS ARM64 PIE)
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "dijun_parking_daemon.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static dijun_park_server_t * volatile g_srv = NULL;
static const char kBuildTag[] = "dijun-parking-detector-v1.0.0-20261208";

static void on_signal(int sig) {
    (void)sig;
    if (g_srv) dijun_park_server_stop(g_srv);
}

static int adopt_ohos_socket(const char *env_name) {
    const char *v = getenv(env_name);
    if (!v || v[0] == '\0') return -1;
    char *end = NULL;
    long fd = strtol(v, &end, 10);
    if (end == v || fd < 3 || fd > 65535) return -1;
    return (int)fd;
}

int main(int argc, char **argv) {
    dijun_park_daemon_cfg_t cfg;
    dijun_park_daemon_cfg_defaults(&cfg);

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--version") == 0) {
            printf("%s\n", kBuildTag);
            return 0;
        } else if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            snprintf(cfg.sock_path, sizeof(cfg.sock_path), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--state") == 0 && i + 1 < argc) {
            snprintf(cfg.core_cfg.state_path, sizeof(cfg.core_cfg.state_path), "%s", argv[++i]);
        }
    }

    signal(SIGPIPE, SIG_IGN);
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    int owns_fd = 0;
    int lfd = adopt_ohos_socket("OHOS_SOCKET_dijun_parking");
    if (lfd < 0) {
        lfd = dijun_park_bind_unix_socket(cfg.sock_path, 0660);
        if (lfd < 0) {
            fprintf(stderr, "[dijun_parking] bind %s failed: %d\n", cfg.sock_path, lfd);
            return 1;
        }
        owns_fd = 1;
    }

    g_srv = dijun_park_server_create(&cfg, lfd, owns_fd);
    if (!g_srv) {
        if (owns_fd) close(lfd);
        return 1;
    }

    int rc = dijun_park_server_run(g_srv);
    dijun_park_server_destroy(g_srv);
    g_srv = NULL;
    return (rc == 0) ? 0 : 1;
}
