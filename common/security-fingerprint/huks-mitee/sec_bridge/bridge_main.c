/* SPDX-License-Identifier: Apache-2.0
 * bridge_main.c — Entry point for /vendor/bin/dijun_sec_fp_bridge (Bionic [vendor] PIE)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_sec_fp_bridge.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static struct dijun_sec_bridge *g_active_bridge = NULL;

static void on_sigterm(int sig)
{
    (void)sig;
    if (g_active_bridge) {
        dijun_sec_bridge_request_stop(g_active_bridge);
    }
}

int main(int argc, char **argv)
{
    struct dijun_sec_bridge_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.sock_dir  = DIJUN_SC_SOCK_DIR;
    cfg.state_dir = "/data/vendor/dijun-sidecar/sec";

    for (int i = 1; i < argc; ++i) {
        if (strncmp(argv[i], "--sock-dir=", 11) == 0) {
            cfg.sock_dir = argv[i] + 11;
        } else if (strncmp(argv[i], "--state-dir=", 12) == 0) {
            cfg.state_dir = argv[i] + 12;
        } else if (strcmp(argv[i], "--no-fp") == 0) {
            cfg.disable_fp = true;
        }
#ifdef DIJUN_HOST_TEST_BUILD
        else if (strncmp(argv[i], "--test-allow-uid=", 17) == 0) {
            cfg.has_test_allow_uid = true;
            cfg.test_allow_uid = (uint32_t)strtoul(argv[i] + 17, NULL, 10);
        }
#endif
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sigterm;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    struct dijun_sec_bridge *br = NULL;
    int rc = dijun_sec_bridge_create(&cfg, &br);
    if (rc != 0) {
        fprintf(stderr, "dijun_sec_fp_bridge: init failed rc=%d\n", rc);
        return 1;
    }
    g_active_bridge = br;
    rc = dijun_sec_bridge_run(br);
    g_active_bridge = NULL;
    dijun_sec_bridge_destroy(br);
    return rc == 0 ? 0 : 1;
}
