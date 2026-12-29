/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * Bionic Sidecar Multi-Camera Host (`xring_cam_host`)
 *
 * Wave C4 (Decision 3B) Single-Engine Architecture:
 * Runs inside the Android Bionic Sidecar namespace (`/vendor/bin/xring_cam_host`)
 * with OS4.0.5.0 camera assets mounted. Routes exclusively through
 * `CamBackendRouter` -> `Os4AidlHalBackend` (stock OS4 AIDL V2 provider over
 * isolated `/dev/cam_binderfs` with Layer-4 on-demand activation and 0-resident
 * idle reclaim). Zero `abort`/`assert`/`exit` imports.
 * ============================================================================ */

#include "cam_backend_router.h"
#include "cam_hal_types.h"
#include "cam_server_core.h"
#include "jpeg_encoder.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

namespace {

volatile sig_atomic_t g_stop = 0;

bool probe_highres_opencl_upscale_support()
{
    /* b000046-r4 P0-2 (NEW-AG): Strictly Fail-Closed by default. Static access(R_OK)
     * on /vendor/lib64/libOpenCL.so + libGLES_mali.so + /dev/mali0 is NEVER sufficient
     * to permit 8192x6144 GPM upscale (b000046-r3 live silicon proved static access()
     * falsely disarmed hr_gpm_guard and triggered XrCamProvider SIGABRT).
     * Without explicit DIJUN_CAM_ALLOW_50MP_GPM_UPSCALE=1, return false immediately so
     * the first 50MP shutter hits ShouldUseHighResGpmSafeFallback() -> safe 4096x3072
     * HW JPEG. With opt-in=1, delegate to the isolated child-process OpenCL probe
     * (dlopen + clGetPlatformIDs + clGetDeviceIDs + clCreateContext). */
    const char *env_override = getenv("DIJUN_CAM_ALLOW_50MP_GPM_UPSCALE");
    if (!env_override || env_override[0] != '1' || env_override[1] != '\0') {
        return false;
    }
    return Os4AidlHalBackend::ProbeHighResOpenClUpscaleSupport(
        "/vendor/lib64/libOpenCL.so",
        "/vendor/lib64/egl/libGLES_mali.so",
        "/vendor/lib64/mali_hybris/libGLES_mali.so",
        "/dev/mali0",
        env_override);
}

void ensure_local_exif_tz()
{
    const char *cur = getenv("TZ");
    if (!cur || !cur[0]) {
        (void)setenv("TZ", "CST-8", 0);
    }
    tzset();
}

void handle_sig(int)
{
    DijunCamServerCore::EmergencyClearCameraActiveStateAsyncSafe();
    __atomic_store_n(&g_stop, 1, __ATOMIC_RELEASE);
}

} // namespace

int main(int argc, char **argv)
{
    ensure_local_exif_tz();

    signal(SIGPIPE, SIG_IGN);
    signal(SIGCHLD, SIG_DFL);
    struct sigaction sa{};
    sa.sa_handler = handle_sig;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    (void)sigaction(SIGTERM, &sa, nullptr);
    (void)sigaction(SIGINT, &sa, nullptr);
    (void)sigaction(SIGHUP, &sa, nullptr);

    const char *sock_path = DIJUN_CAM_SOCKET_PATH;
    const char *jpeg_dir = "/data/local/tmp";
    const char *provider_conf = nullptr;
    const char *truth_dict = nullptr;
    bool allow_self_uid = false;
    bool probe_only = false;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            sock_path = argv[++i];
        } else if (strcmp(argv[i], "--jpeg-dir") == 0 && i + 1 < argc) {
            jpeg_dir = argv[++i];
        } else if (strcmp(argv[i], "--provider-conf") == 0 && i + 1 < argc) {
            provider_conf = argv[++i];
        } else if (strcmp(argv[i], "--truth-dict") == 0 && i + 1 < argc) {
            truth_dict = argv[++i];
        } else if (strcmp(argv[i], "--allow-self-uid") == 0) {
            allow_self_uid = true;
        } else if (strcmp(argv[i], "--probe-hal-only") == 0) {
            probe_only = true;
        }
    }

    dijun_cam_install_host_crash_logger();
    dijun_cam_write_diag_line(
        "startup: build=wave-c4-aidl-single-engine exp_tag=%s sock=%s probe_only=%u",
        dijun_cam_build_tag(), sock_path, probe_only ? 1u : 0u);

    CamBackendRouter router;
    if (provider_conf && provider_conf[0]) {
        (void)router.LoadConfigFile(provider_conf);
    } else {
        (void)router.LoadConfig(DIJUN_CAM_PROV_CONF_OVERRIDE, DIJUN_CAM_PROV_CONF_DEFAULT);
    }
    if (truth_dict && truth_dict[0]) {
        router.SetTruthDictPaths(truth_dict, DIJUN_AIDL_DEFAULT_TRUTH_CONF);
    }
    const char *gpm_env = getenv("DIJUN_CAM_ALLOW_50MP_GPM_UPSCALE");
    const bool gpm_opt_in = (gpm_env && gpm_env[0] == '1' && gpm_env[1] == '\0');
    const bool gpm_opencl_ok = probe_highres_opencl_upscale_support();
    router.SetHighResGpmUpscaleSupported(gpm_opencl_ok);
    dijun_cam_write_diag_line("highres_opencl_preflight: gpm_upscale_supported=%u opt_in=%u",
                              gpm_opencl_ok ? 1u : 0u, gpm_opt_in ? 1u : 0u);

    /* Single-Engine Cutover: unconditionally route through Os4AidlHalBackend.
     * Boot daemon enters 0-resident lazy standby (`eager_init = probe_only`);
     * any invalid config or provider failure latches Fail-Closed diagnostics. */
    DijunCamServerCore core;
    int arc = core.InitAidlBackend(CamBackendRouter::ServerOps(), &router, jpeg_dir, probe_only);
    struct dijun_cam_router_status rst{};
    router.GetStatus(&rst);
    dijun_cam_write_diag_line(
        "cam_s1_s2_router: decision=%s mode=%s enable=%u aidl_state=%s stage=%s cams=%u phys=%u sat9002=%u vtags=%u rc=%d reason=%s",
        CamBackendRouter::DecisionName(rst.decision),
        CamBackendRouter::ConfModeName(rst.config_backend_mode),
        rst.config_enable ? 1u : 0u,
        dijun_aidl_state_name(rst.aidl_diag.state),
        dijun_aidl_stage_name(rst.aidl_diag.fail_stage),
        rst.aidl_diag.discovered_camera_count,
        rst.aidl_diag.physical_camera_count,
        rst.aidl_diag.sat_0x9002_enabled ? 1u : 0u,
        rst.aidl_diag.vendor_tag_count,
        arc,
        rst.reason);
    if (probe_only) {
        char txt[2048];
        size_t len = router.FormatStatusText(txt, sizeof(txt));
        if (len > 0u) {
            fwrite(txt, 1u, len, stdout);
        }
        router.Shutdown();
        return (arc == 0) ? 0 : 1;
    }

    int rc = core.RunLoop(sock_path, allow_self_uid, &g_stop);
    router.Shutdown();
    return rc;
}
