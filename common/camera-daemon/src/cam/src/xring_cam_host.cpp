/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * Bionic Sidecar Multi-Camera Host (`xring_cam_host`)
 *
 * Runs inside the Android Bionic Sidecar namespace (`/vendor/bin/xring_cam_host`)
 * with OS4.0.5.0 camera assets mounted. Attempts live OS4 HAL initialization
 * (`librcam_rci_provider_wrapper.so` + `mapper.xring.so` + `/dev/xrisp-manager`),
 * cleanly engages DEGRADED_SW fallback when hardware/dev nodes are absent, and
 * serves `/dev/unix/socket/dijun/cam.v1` (`id=0 ovx9100`, `id=1 ov32b`, `id=2`,
 * `id=3`, DMA-BUF/fence zero-copy preview, baseline JPEG still capture, Route B
 * preemption). Zero `abort`/`assert`/`exit` imports.
 * ============================================================================ */

#include "cam_server_core.h"
#include "jpeg_encoder.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

volatile sig_atomic_t g_stop = 0;

void handle_sig(int)
{
    DijunCamServerCore::EmergencyClearCameraActiveStateAsyncSafe();
    __atomic_store_n(&g_stop, 1, __ATOMIC_RELEASE);
}

} // namespace

int main(int argc, char **argv)
{
    if (DijunCamServerCore::IsIspWorkerArgv(argc, argv)) {
        return DijunCamServerCore::RunIspWorkerMain(argc, argv);
    }

    signal(SIGPIPE, SIG_IGN);
    signal(SIGCHLD, SIG_DFL); /* Ensure waitpid() always reaps & observes preflight child SIGABRT */
    struct sigaction sa{};
    sa.sa_handler = handle_sig;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    (void)sigaction(SIGTERM, &sa, nullptr);
    (void)sigaction(SIGINT, &sa, nullptr);
    (void)sigaction(SIGHUP, &sa, nullptr);

    const char *sock_path = DIJUN_CAM_SOCKET_PATH;
    const char *jpeg_dir = "/data/local/tmp";
    const char *provider_so = nullptr;
    const char *mapper_so = nullptr;
    const char *xrisp_dev = nullptr;
    uint32_t preflight_timeout_ms = 0u;
    bool allow_self_uid = false;
    bool probe_only = false;
    bool enable_hw = true;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            sock_path = argv[++i];
        } else if (strcmp(argv[i], "--jpeg-dir") == 0 && i + 1 < argc) {
            jpeg_dir = argv[++i];
        } else if (strcmp(argv[i], "--provider-so") == 0 && i + 1 < argc) {
            provider_so = argv[++i];
        } else if (strcmp(argv[i], "--mapper-so") == 0 && i + 1 < argc) {
            mapper_so = argv[++i];
        } else if (strcmp(argv[i], "--xrisp-dev") == 0 && i + 1 < argc) {
            xrisp_dev = argv[++i];
        } else if (strcmp(argv[i], "--preflight-timeout-ms") == 0 && i + 1 < argc) {
            unsigned long v = strtoul(argv[++i], nullptr, 10);
            if (v >= 50UL && v <= 30000UL) {
                preflight_timeout_ms = static_cast<uint32_t>(v);
            }
        } else if (strcmp(argv[i], "--allow-self-uid") == 0) {
            allow_self_uid = true;
        } else if (strcmp(argv[i], "--probe-hal-only") == 0) {
            probe_only = true;
        } else if (strcmp(argv[i], "--no-hw-probe") == 0) {
            enable_hw = false;
        }
    }

    struct dijun_os4_probe_cfg cfg{};
    cfg.provider_so_path = provider_so;
    cfg.mapper_so_path = mapper_so;
    cfg.xrisp_dev_path = xrisp_dev;
    cfg.enable_hw_probe = enable_hw ? 1 : 0;
    cfg.require_xrisp_dev = 1;
    cfg.skip_fork_preflight = 0;
    cfg.preflight_timeout_ms = preflight_timeout_ms;

    Os4HalBridge::InstallHostCrashLogger();
    Os4HalBridge::WriteDiagLine(
        "startup: build=postw48-r2-isolated-isp-worker exp_tag=%s s5_diag=sig_dladdr_rpc_host_crash sock=%s enable_hw=%u preflight_timeout_ms=%u default_timeout_ms=%u",
        dijun_cam_build_tag(), sock_path, cfg.enable_hw_probe, cfg.preflight_timeout_ms, DIJUN_DEFAULT_PREFLIGHT_TIMEOUT_MS);

    DijunCamServerCore core;
    if (probe_only) {
        core.Init(&cfg, jpeg_dir);
        const auto st = core.hal_status();
        printf("backend=%u reason=%s xrisp=%u isp_fw=%u provider=%u mapper=%u hw_cams=%u\n",
               st.backend,
               st.reason,
               st.xrisp_present,
               st.isp_fw_present,
               st.provider_loaded,
               st.mapper_loaded,
               st.hw_camera_count);
        return 0;
    }

    /* R2 P0 Root-Cause Fix:
     * Main arbiter parent NEVER dlopens librcam_rci_provider_wrapper.so;
     * all OS4 RCI HAL + /dev/xrisp-manager (/dev/video0) singletons live inside an
     * isolated xring_isp_worker subprocess terminated in <60ms on Route B preemption! */
    core.InitIsolatedWorker(&cfg, jpeg_dir, "/proc/self/exe");
    return core.RunLoop(sock_path, allow_self_uid, &g_stop);
}
