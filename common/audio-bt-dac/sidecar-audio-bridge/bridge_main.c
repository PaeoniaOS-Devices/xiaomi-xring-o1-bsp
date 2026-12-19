/* SPDX-License-Identifier: Apache-2.0
 * bridge_main.c — Entry point for /vendor/bin/dijun_sidecar_bridge (all 6 endpoints)
 * and /vendor/bin/xr_audio_server (--audio-only mode).
 */
#include "dijun_sidecar_bridge.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static volatile sig_atomic_t g_stopping = 0;

static void on_sig(int sig) {
    (void)sig;
    g_stopping = 1;
}

int main(int argc, char **argv) {
    struct dijun_bridge_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.sock_dir = DIJUN_SC_SOCK_DIR;
    cfg.stage_mask = 1u;
#ifdef XR_AUDIO_SERVER_DEFAULT_ONLY
    cfg.audio_only = true;
#endif

    for (int i = 1; i < argc; i++) {
        if (strncmp(argv[i], "--sock-dir=", 11) == 0) {
            cfg.sock_dir = argv[i] + 11;
        } else if (strncmp(argv[i], "--stage=", 8) == 0) {
            cfg.stage_mask = (uint32_t)strtoul(argv[i] + 8, NULL, 10);
        } else if (strcmp(argv[i], "--audio-only") == 0) {
            cfg.audio_only = true;
        } else if (strcmp(argv[i], "--mock-audio") == 0) {
            cfg.mock_audio = true;
        } else if (strcmp(argv[i], "--version") == 0) {
            printf("dijun_sidecar_bridge-%s (audio_only=%d)\n", XR_AUDIO_BRIDGE_BUILD_TAG, (int)cfg.audio_only);
            return 0;
        }
    }

    signal(SIGTERM, on_sig);
    signal(SIGINT, on_sig);
    signal(SIGPIPE, SIG_IGN);

    struct dijun_bridge_server srv;
    int rc = dijun_bridge_init(&srv, &cfg);
    if (rc != 0) {
        fprintf(stderr, "dijun_sidecar_bridge: init failed rc=%d\n", rc);
        return 1;
    }

    fprintf(stderr, "DIJUN_SIDECAR_BRIDGE_READY=1 pid=%d dir=%s audio_only=%d smartpa=%d\n",
            (int)getpid(), cfg.sock_dir, (int)cfg.audio_only, (int)srv.audio.smartpa_protected);

    while (!g_stopping) {
        (void)dijun_bridge_poll_once(&srv, 500);
    }

    bool worker_stuck = dijun_bridge_shutdown(&srv);
    if (worker_stuck) {
        fflush(NULL);
        _exit(0);
    }
    return 0;
}
