/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * dijun `CameraSessionArbiter` Protocol Server (`xring_cam_arbiter_stub`)
 *
 * Pure OHOS musl fallback server sharing `DijunCamServerCore` with Bionic
 * `xring_cam_host`. Endpoint: `/dev/unix/socket/dijun/cam.v1`.
 * ============================================================================ */

#include "cam_server_core.h"
#include "jpeg_encoder.h"

#include <signal.h>
#include <string.h>

namespace {

volatile sig_atomic_t g_stop = 0;

void handle_sig(int)
{
    DijunCamServerCore::EmergencyClearCameraActiveStateAsyncSafe();
    __atomic_store_n(&g_stop, 1, __ATOMIC_RELEASE);
}

} // namespace

int main(int argc, char **argv, char **)
{
    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa{};
    sa.sa_handler = handle_sig;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    (void)sigaction(SIGTERM, &sa, nullptr);
    (void)sigaction(SIGINT, &sa, nullptr);
    (void)sigaction(SIGHUP, &sa, nullptr);

    const char *sock_path = DIJUN_CAM_SOCKET_PATH;
    const char *jpeg_dir = "/data/local/tmp";
    bool allow_self_uid = false;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            sock_path = argv[++i];
        } else if (strcmp(argv[i], "--jpeg-dir") == 0 && i + 1 < argc) {
            jpeg_dir = argv[++i];
        } else if (strcmp(argv[i], "--allow-self-uid") == 0) {
            allow_self_uid = true;
        }
    }

    struct dijun_os4_probe_cfg cfg{};
    cfg.enable_hw_probe = 0; /* OHOS musl arbiter operates in safe SW/arbiter mode */
    cfg.require_xrisp_dev = 0;

    Os4HalBridge::WriteDiagLine("arbiter_stub: startup exp_tag=%s sock=%s", dijun_cam_build_tag(), sock_path);
    DijunCamServerCore core;
    core.Init(&cfg, jpeg_dir);
    return core.RunLoop(sock_path, allow_self_uid, &g_stop);
}
