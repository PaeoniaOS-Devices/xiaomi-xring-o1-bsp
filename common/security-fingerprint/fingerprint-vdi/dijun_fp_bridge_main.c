/* SPDX-License-Identifier: Apache-2.0
 * dijun_fp_bridge_main.c - Entrypoint for Goodix Ultrasonic FP Sidecar Bridge
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_fp_sidecar_bridge.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop = 0;

static void on_signal(int sig)
{
    (void)sig;
    g_stop = 1;
}

int main(int argc, char **argv)
{
    struct dijun_fp_bridge_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.sock_dir      = DIJUN_SC_SOCK_DIR;
    cfg.sock_name     = DIJUN_FP_SOCK_NAME;
    cfg.state_dir     = "/data/vendor/sec_bridge";
    cfg.long_press_ms = DIJUN_FP_LONG_PRESS_DEFAULT_MS;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--version") == 0) {
            printf("dijun_fp_sidecar_bridge %s\n", DIJUN_FP_BRIDGE_BUILD_TAG);
            return 0;
        } else if (strcmp(argv[i], "--check-mfp-aidl") == 0) {
            int32_t sid = -1, mpid = -1;
            char diag[192];
            diag[0] = '\0';
            int rc = dijun_goodix_hal_check_mfp_service_once(&sid, &mpid, diag, sizeof(diag));
            printf("MFP_AIDL_CHECK rc=%d sensor_id=%d mfp_pid=%d diag=%s\n",
                   rc, (int)sid, (int)mpid, diag);
            return (rc == 0) ? 0 : 1;
        } else if (strcmp(argv[i], "--sock-dir") == 0 && i + 1 < argc) {
            cfg.sock_dir = argv[++i];
        } else if (strncmp(argv[i], "--sock-dir=", 11) == 0) {
            cfg.sock_dir = argv[i] + 11;
        } else if (strcmp(argv[i], "--sock-name") == 0 && i + 1 < argc) {
            cfg.sock_name = argv[++i];
        } else if (strcmp(argv[i], "--state-dir") == 0 && i + 1 < argc) {
            cfg.state_dir = argv[++i];
        } else if (strncmp(argv[i], "--state-dir=", 12) == 0) {
            cfg.state_dir = argv[i] + 12;
        } else if (strcmp(argv[i], "--xiaomi-fp-dev") == 0 && i + 1 < argc) {
            cfg.xiaomi_fp_dev = argv[++i];
        } else if (strcmp(argv[i], "--fingerdown-sysfs") == 0 && i + 1 < argc) {
            cfg.fingerdown_sysfs = argv[++i];
        } else if (strncmp(argv[i], "--goodix-so=", 12) == 0) {
            cfg.goodix_so_path = argv[i] + 12;
        } else if (strncmp(argv[i], "--gf-hal-so=", 12) == 0) {
            cfg.gf_hal_so_path = argv[i] + 12;
        } else if (strncmp(argv[i], "--goodix-store=", 15) == 0) {
            cfg.goodix_store_dir = argv[i] + 15;
        } else if (strncmp(argv[i], "--fp-mode-conf=", 15) == 0) {
            cfg.fp_mode_conf_path = argv[i] + 15;
        } else if (strncmp(argv[i], "--battery-cap=", 14) == 0) {
            cfg.battery_cap_path = argv[i] + 14;
        } else if (strncmp(argv[i], "--low-bat-cutoff=", 17) == 0) {
            int c = atoi(argv[i] + 17);
            if (c >= 0 && c <= 80) {
                cfg.low_bat_cutoff_pct = c;
            }
        } else if (strncmp(argv[i], "--sensor-y-permil=", 18) == 0) {
            cfg.sensor_y_permil_override = atoi(argv[i] + 18);
        } else if (strcmp(argv[i], "--long-press-ms") == 0 && i + 1 < argc) {
            long v = strtol(argv[++i], NULL, 10);
            if (v >= 100 && v <= 5000) {
                cfg.long_press_ms = (uint32_t)v;
            }
        } else if (strcmp(argv[i], "--allow-self-uid") == 0) {
            cfg.allow_self_uid = true;
        }
    }

    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, on_signal);
    signal(SIGINT, on_signal);

    struct dijun_fp_bridge *b = dijun_fp_bridge_create(&cfg);
    if (!b) {
        fprintf(stderr, "dijun_fp_sidecar_bridge: create failed\n");
        return 1;
    }
    if (dijun_fp_bridge_start(b) != 0) {
        fprintf(stderr, "dijun_fp_sidecar_bridge: start failed\n");
        dijun_fp_bridge_destroy(b);
        return 1;
    }

    while (!g_stop) {
        usleep(100000);
    }

    dijun_fp_bridge_destroy(b);
    return 0;
}
