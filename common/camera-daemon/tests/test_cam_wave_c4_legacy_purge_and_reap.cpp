/* SPDX-License-Identifier: Apache-2.0
 * test_cam_wave_c4_legacy_purge_and_reap.cpp - Wave C4 (Decision 3B) Dedicated
 * Regression & Concurrency Suite (Host Normal + ASan/UBSan/LSan + TSan, fd_delta=0):
 *   T1: Physical deletion of legacy RCI bridge & CPU LUT files + Fail-Closed config gates
 *       (`camera_provider.conf`, `cam_prov_config_load_file`, `CamBackendRouter`).
 *   T2: Zero handwritten CPU fake algorithms runtime proof over live AF_UNIX SOCK_SEQPACKET:
 *       - T2a: Zero CPU soft LUT / filter mutation on QueueFrame & QuickView (NV12 bit-identical).
 *       - T2b: Zero CPU radial ellipse fake bokeh & zero >=20x CPU unsharp on CaptureStill.
 *       - T2c: Zero native 0x21 BLOB JPEG decode->CPU-fake->soft-JPEG re-encode bypass.
 *       - T2d: Zero 4-frame CPU weighted fake night blend in DPS (submit_frame called strictly 1x).
 *   T3: Layer-4 0-process / 0-zombie / 0-stale-UDS / 0-FD idle reclaim + concurrency stress:
 *       - T3a: Real fork/exec Layer-4 controller + 8-thread concurrent acquire/release +
 *              idle timeout -> resident=0, binderfs=unmounted, 0 zombies, idle peer UDS reap -> 0.
 *       - T3b: DijunCamServerCore + DijunHald8ColorSessionArbiter 0-resident standby, Route-A
 *              idle lease reclaim, Route-B <120ms yield with immediate UDS disconnect and
 *              zero spurious eager provider respawn, camera_active.state == "0\n", fd_delta == 0.
 *   T4: `xr_tuning` 6-bin consolidation invariant & zero host home-dir hardcoding check.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "cam_backend_router.h"
#include "cam_client_session.h"
#include "cam_hal_types.h"
#include "cam_provider_sidecar_ctrl.h"
#include "cam_server_core.h"
#include "jpeg_encoder.h"
#include "hald8_color_session_arbiter.h"
#include "os4_aidl_hal_backend.h"

#include "dijun_camera_daemon.cpp"

#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <string>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <vector>

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

namespace {

int g_pass = 0;
int g_fail = 0;

#define C4CHECK(cond, msg) do { \
    if (cond) { ++g_pass; } \
    else { ++g_fail; fprintf(stderr, "[FAIL] %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, (msg), errno); } \
} while (0)

int count_open_fds()
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int cnt = 0;
    struct dirent *de = nullptr;
    while ((de = readdir(d)) != nullptr) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        if (atoi(de->d_name) == dfd) continue;
        ++cnt;
    }
    closedir(d);
    return cnt;
}

uint64_t mono_ms()
{
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
           static_cast<uint64_t>(ts.tv_nsec / 1000000L);
}

int make_memfd(const char *name, size_t bytes)
{
    int fd = static_cast<int>(syscall(SYS_memfd_create, name, MFD_CLOEXEC));
    if (fd < 0) return -1;
    if (ftruncate(fd, static_cast<off_t>(bytes)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

void write_text_file(const char *path, const char *body, mode_t mode = 0644)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd >= 0) {
        (void)write(fd, body, strlen(body));
        (void)fchmod(fd, mode);
        close(fd);
    }
}

std::string read_text_file(const std::string &path)
{
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return "";
    std::string out;
    char buf[4096];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n <= 0) break;
        out.append(buf, static_cast<size_t>(n));
    }
    close(fd);
    return out;
}

bool wait_state_eq(const std::string &path, const char *want, int max_ms = 1000)
{
    for (int t = 0; t <= max_ms; t += 10) {
        if (read_text_file(path) == want) return true;
        usleep(10000);
    }
    return read_text_file(path) == want;
}

void fill_deterministic_nv12(uint8_t *buf, uint32_t w, uint32_t h, uint32_t stride)
{
    for (uint32_t y = 0u; y < h; ++y) {
        for (uint32_t x = 0u; x < w; ++x) {
            buf[y * stride + x] = static_cast<uint8_t>(24u + ((x * 7u + y * 13u) % 200u));
        }
    }
    uint8_t *uv = buf + static_cast<size_t>(stride) * h;
    for (uint32_t y = 0u; y < h / 2u; ++y) {
        for (uint32_t x = 0u; x < w; x += 2u) {
            uv[y * stride + x] = static_cast<uint8_t>(60u + ((x + y * 5u) % 130u));
            uv[y * stride + x + 1u] = static_cast<uint8_t>(70u + ((x * 3u + y * 7u) % 120u));
        }
    }
}

/* ==================== T1: Legacy Purge & Fail-Closed Config Gate ==================== */

void test_t1_legacy_purge_and_config_gate(const char *td, const char *bsp_root)
{
    if (bsp_root && bsp_root[0]) {
        const std::string src_dir = std::string(bsp_root) + "/bsp/camera-daemon/src/cam/src/";
        C4CHECK(access((src_dir + "os4_hal_bridge.cpp").c_str(), F_OK) != 0,
                "T1 os4_hal_bridge.cpp physically deleted");
        C4CHECK(access((src_dir + "os4_hal_bridge.h").c_str(), F_OK) != 0,
                "T1 os4_hal_bridge.h physically deleted");
        C4CHECK(access((src_dir + "hald8_color_lut_pipeline.cpp").c_str(), F_OK) != 0,
                "T1 hald8_color_lut_pipeline.cpp physically deleted");
        C4CHECK(access((src_dir + "hald8_color_lut_pipeline.h").c_str(), F_OK) != 0,
                "T1 hald8_color_lut_pipeline.h physically deleted");
        C4CHECK(access((src_dir + "cam_hal_types.h").c_str(), F_OK) == 0,
                "T1 pure cam_hal_types.h present");
        C4CHECK(access((src_dir + "cam_hal_utils.cpp").c_str(), F_OK) == 0,
                "T1 pure cam_hal_utils.cpp present");

        const std::string repo_conf = std::string(bsp_root) + "/bsp/camera-daemon/configs/camera_provider.conf";
        const std::string conf_txt = read_text_file(repo_conf);
        C4CHECK(!conf_txt.empty(), "T1 repo camera_provider.conf readable");
        C4CHECK(conf_txt.find("legacy_rci") == std::string::npos &&
                conf_txt.find("os4_hal_bridge") == std::string::npos &&
                conf_txt.find("legacy_os4_bridge_keep") == std::string::npos,
                "T1 repo camera_provider.conf contains zero legacy bridge tokens");

        struct cam_prov_config pcfg{};
        C4CHECK(cam_prov_config_load_file(repo_conf.c_str(), &pcfg) == 0 &&
                pcfg.enable && pcfg.backend_mode == CAM_PROV_MODE_AIDL_DUAL,
                "T1 repo camera_provider.conf loads as pure AIDL");

        CamBackendRouter router;
        C4CHECK(router.LoadConfigFile(repo_conf.c_str()) == 0 && router.ShouldUseAidl(),
                "T1 CamBackendRouter loads repo conf in pure AIDL mode");
    }

    const std::string c_leg_mode = std::string(td) + "/c4_leg_mode.conf";
    const std::string c_leg_keep = std::string(td) + "/c4_leg_keep.conf";
    const std::string c_dis = std::string(td) + "/c4_dis.conf";
    write_text_file(c_leg_mode.c_str(), "enable=1\nbackend_mode=legacy_rci\n");
    write_text_file(c_leg_keep.c_str(), "enable=1\nlegacy_os4_bridge_keep=1\n");
    write_text_file(c_dis.c_str(), "enable=0\nbackend_mode=aidl_dual\n");

    struct cam_prov_config pcfg{};
    C4CHECK(cam_prov_config_load_file(c_leg_mode.c_str(), &pcfg) == -EINVAL,
            "T1 cam_prov_config rejects backend_mode=legacy_rci (-EINVAL)");
    C4CHECK(cam_prov_config_load_file(c_leg_keep.c_str(), &pcfg) == -EINVAL,
            "T1 cam_prov_config rejects legacy_os4_bridge_keep=1 (-EINVAL)");

    CamBackendRouter r1, r2, r3;
    C4CHECK(r1.LoadConfigFile(c_leg_mode.c_str()) == -EINVAL && r1.ShouldUseAidl(),
            "T1 CamBackendRouter rejects backend_mode=legacy_rci Fail-Closed");
    C4CHECK(r2.LoadConfigFile(c_leg_keep.c_str()) == -EINVAL && r2.ShouldUseAidl(),
            "T1 CamBackendRouter rejects legacy_os4_bridge_keep=1 Fail-Closed");
    struct dijun_cam_router_status st3{};
    C4CHECK(r3.LoadConfigFile(c_dis.c_str()) == -ECANCELED && r3.InitAidlBackend() < 0 && r3.ShouldUseAidl(),
            "T1 CamBackendRouter latches enable=0 Fail-Closed (InitAidlBackend fails, zero legacy fallback)");
    r3.GetStatus(&st3);
    C4CHECK(st3.decision == DIJUN_CAM_ROUTE_DECISION_AIDL_FAILED && !st3.silent_fallback_allowed,
            "T1 enable=0 decision == AIDL_FAILED with silent_fallback_allowed == false");

    (void)unlink(c_leg_mode.c_str());
    (void)unlink(c_leg_keep.c_str());
    (void)unlink(c_dis.c_str());
}

/* ==================== Mock AIDL Ops for T2 & T3b ==================== */

struct MockWaveC4Aidl {
    std::atomic<int> ensure_ready_calls{0};
    std::atomic<int> release_idle_calls{0};
    std::atomic<int> submit_frame_calls{0};
    std::atomic<int> capture_still_calls{0};
    std::atomic<int> yield_route_b_calls{0};
    std::atomic<int> reacquire_route_b_calls{0};
    std::atomic<uint32_t> extra_active_dps_jobs{0u};
    std::atomic<bool> fail_next_submit_frame{false};
    std::atomic<bool> emit_native_blob_jpeg{false};
    std::atomic<uint32_t> ensure_ready_delay_ms{0u};
    std::atomic<bool> warmup_canceled{false};
    std::atomic<int> cancel_warmup_calls{0};
    std::atomic<int> stop_stream_calls{0};
    std::atomic<uint32_t> last_cfg_pw{0u};
    std::atomic<uint32_t> last_cfg_ph{0u};
    std::atomic<uint32_t> last_submit_w{0u};
    std::atomic<uint32_t> last_submit_h{0u};
    std::vector<uint8_t> last_nv12_written;
    std::vector<uint8_t> last_blob_jpeg;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_t io_mu = PTHREAD_MUTEX_INITIALIZER;
};

int c4_aidl_init(void *) { return 0; }
int c4_aidl_init_standby(void *) { return 0; }
int c4_aidl_ensure_ready(void *ctx)
{
    auto *m = static_cast<MockWaveC4Aidl *>(ctx);
    pthread_mutex_lock(&m->io_mu);
    m->ensure_ready_calls.fetch_add(1, std::memory_order_acq_rel);
    const uint32_t delay_ms = m->ensure_ready_delay_ms.load(std::memory_order_acquire);
    uint32_t slept = 0u;
    while (slept < delay_ms) {
        if (m->warmup_canceled.load(std::memory_order_acquire)) {
            pthread_mutex_unlock(&m->io_mu);
            return -ECANCELED;
        }
        usleep(5000);
        slept += 5u;
    }
    if (m->warmup_canceled.load(std::memory_order_acquire)) {
        pthread_mutex_unlock(&m->io_mu);
        return -ECANCELED;
    }
    pthread_mutex_unlock(&m->io_mu);
    return 0;
}
void c4_aidl_cancel_warmup(void *ctx)
{
    auto *m = static_cast<MockWaveC4Aidl *>(ctx);
    m->cancel_warmup_calls.fetch_add(1, std::memory_order_acq_rel);
    m->warmup_canceled.store(true, std::memory_order_release);
}
void c4_aidl_clear_cancel_warmup(void *ctx)
{
    static_cast<MockWaveC4Aidl *>(ctx)->warmup_canceled.store(false, std::memory_order_release);
}
int c4_aidl_release_idle_lease(void *ctx)
{
    static_cast<MockWaveC4Aidl *>(ctx)->release_idle_calls.fetch_add(1, std::memory_order_acq_rel);
    return 0;
}
void c4_aidl_shutdown(void *) {}

uint32_t c4_aidl_enum_sensors(void *, struct dijun_cam_sensor_desc *out, uint32_t max_descs)
{
    if (!out || max_descs == 0u) return 0u;
    memset(out, 0, sizeof(*out));
    out[0].sensor_id = 0u;
    out[0].facing = 0u;
    out[0].orientation = 90;
    out[0].active_width = 4096u;
    out[0].active_height = 3072u;
    out[0].preview_width = 160u;
    out[0].preview_height = 120u;
    out[0].hal_backend = DIJUN_CAM_BACKEND_OS4_HW;
    out[0].flash_available = 1u;
    out[0].online = 1u;
    snprintf(out[0].camera_id, sizeof(out[0].camera_id), "device/0");
    snprintf(out[0].sensor_name, sizeof(out[0].sensor_name), "ovx9100");
    return 1u;
}

void c4_aidl_fill_hal_status(void *, struct dijun_os4_hal_status *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->backend = DIJUN_CAM_BACKEND_OS4_HW;
    out->hw_camera_count = 1u;
}

int c4_aidl_configure_stream(
    void *ctx, uint32_t, uint32_t pw, uint32_t ph, uint32_t, uint32_t, uint32_t,
    const struct dijun_cam_settings *)
{
    auto *m = static_cast<MockWaveC4Aidl *>(ctx);
    m->last_cfg_pw.store(pw, std::memory_order_release);
    m->last_cfg_ph.store(ph, std::memory_order_release);
    return 0;
}
int c4_aidl_stop_stream(void *ctx)
{
    auto *m = static_cast<MockWaveC4Aidl *>(ctx);
    pthread_mutex_lock(&m->io_mu);
    m->stop_stream_calls.fetch_add(1, std::memory_order_acq_rel);
    pthread_mutex_unlock(&m->io_mu);
    return 0;
}
int c4_aidl_route_zoom(void *, uint32_t z, uint32_t, uint32_t *out_sid, uint32_t *out_z)
{
    if (out_sid) *out_sid = 0u;
    if (out_z) *out_z = z;
    return 0;
}

int c4_aidl_submit_frame(
    void *ctx, int32_t, const struct dijun_isp_render_params *params, int dmabuf_fd,
    const struct dijun_cam_settings *)
{
    auto *m = static_cast<MockWaveC4Aidl *>(ctx);
    m->submit_frame_calls.fetch_add(1, std::memory_order_acq_rel);
    if (params) {
        m->last_submit_w.store(params->width, std::memory_order_release);
        m->last_submit_h.store(params->height, std::memory_order_release);
    }
    if (m->fail_next_submit_frame.exchange(false, std::memory_order_acq_rel)) {
        return -EIO;
    }
    if (dmabuf_fd >= 0 && params && params->stride >= params->width && params->height > 0u) {
        const size_t bytes = static_cast<size_t>(params->stride) * params->height * 3u / 2u;
        void *map = mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_SHARED, dmabuf_fd, 0);
        if (map != MAP_FAILED) {
            fill_deterministic_nv12(static_cast<uint8_t *>(map), params->width, params->height, params->stride);
            pthread_mutex_lock(&m->mu);
            m->last_nv12_written.assign(static_cast<uint8_t *>(map), static_cast<uint8_t *>(map) + bytes);
            pthread_mutex_unlock(&m->mu);
            munmap(map, bytes);
        }
    }
    return 0;
}

int c4_aidl_capture_still_v2(
    void *ctx, uint32_t, const struct dijun_isp_render_params *params, int,
    uint8_t *mapped_buf, size_t buf_bytes, uint32_t, const struct dijun_cam_settings *,
    uint32_t *, uint32_t *, uint8_t *, float[4], uint8_t *,
    struct dijun_flash_converge_stats *, size_t *out_blob_jpeg_len)
{
    auto *m = static_cast<MockWaveC4Aidl *>(ctx);
    m->capture_still_calls.fetch_add(1, std::memory_order_acq_rel);
    if (out_blob_jpeg_len) *out_blob_jpeg_len = 0u;
    if (!params || !mapped_buf) return -EINVAL;

    if (m->emit_native_blob_jpeg.load(std::memory_order_acquire)) {
        /* Synthesize a valid native MIVI 0x21 BLOB JPEG containing a unique APP15 signature */
        std::vector<uint8_t> src_nv12(static_cast<size_t>(params->width) * params->height * 3u / 2u);
        fill_deterministic_nv12(src_nv12.data(), params->width, params->height, params->width);
        std::vector<uint8_t> raw_jpeg(buf_bytes);
        size_t jsz = 0u;
        if (dijun_nv12_encode_baseline_jpeg(
                src_nv12.data(), params->width, params->height, params->width, 90u,
                raw_jpeg.data(), raw_jpeg.size(), &jsz) != 0 || jsz < 4u) {
            return -EIO;
        }
        /* Insert custom APP15 marker "MIVI_C4_BLOB_PASSTHROUGH" right after SOI (0xFF 0xD8) */
        const char sig[] = "MIVI_C4_BLOB_PASSTHROUGH";
        const uint16_t mlen = static_cast<uint16_t>(2u + sizeof(sig));
        std::vector<uint8_t> marked;
        marked.reserve(jsz + 2u + mlen);
        marked.push_back(0xFFu);
        marked.push_back(0xD8u);
        marked.push_back(0xFFu);
        marked.push_back(0xEFu); /* APP15 */
        marked.push_back(static_cast<uint8_t>((mlen >> 8) & 0xFFu));
        marked.push_back(static_cast<uint8_t>(mlen & 0xFFu));
        marked.insert(marked.end(), sig, sig + sizeof(sig));
        marked.insert(marked.end(), raw_jpeg.begin() + 2, raw_jpeg.begin() + static_cast<ptrdiff_t>(jsz));
        if (marked.size() > buf_bytes) return -ENOSPC;
        memcpy(mapped_buf, marked.data(), marked.size());
        if (out_blob_jpeg_len) *out_blob_jpeg_len = marked.size();
        pthread_mutex_lock(&m->mu);
        m->last_blob_jpeg = marked;
        pthread_mutex_unlock(&m->mu);
        return 0;
    }

    const size_t need = static_cast<size_t>(params->stride) * params->height * 3u / 2u;
    if (need > buf_bytes) return -ENOSPC;
    fill_deterministic_nv12(mapped_buf, params->width, params->height, params->stride);
    pthread_mutex_lock(&m->mu);
    m->last_nv12_written.assign(mapped_buf, mapped_buf + need);
    pthread_mutex_unlock(&m->mu);
    return 0;
}

void c4_aidl_get_latest_hw_meta(void *, struct dijun_hw_result_meta *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->valid = 1u;
    out->exposure_us = 10000u;
    out->iso_gain = 100u;
}
void c4_aidl_fill_hw_diag(void *, struct dijun_os4_hw_diag *out)
{
    if (out) memset(out, 0, sizeof(*out));
}
int c4_aidl_yield_route_b(void *ctx, uint32_t, uint64_t *us)
{
    static_cast<MockWaveC4Aidl *>(ctx)->yield_route_b_calls.fetch_add(1, std::memory_order_acq_rel);
    if (us) *us = 250ULL;
    return 0;
}
int c4_aidl_reacquire_route_b(void *ctx)
{
    static_cast<MockWaveC4Aidl *>(ctx)->reacquire_route_b_calls.fetch_add(1, std::memory_order_acq_rel);
    return 0;
}
size_t c4_aidl_format_summary(void *, char *buf, size_t cap)
{
    return static_cast<size_t>(snprintf(buf, cap, "wave_c4_mock=1"));
}
uint32_t c4_aidl_active_dps_jobs(void *ctx)
{
    return static_cast<MockWaveC4Aidl *>(ctx)->extra_active_dps_jobs.load(std::memory_order_acquire);
}

DijunCamAidlOps make_c4_aidl_ops()
{
    DijunCamAidlOps ops{};
    ops.init = c4_aidl_init;
    ops.init_standby = c4_aidl_init_standby;
    ops.ensure_ready = c4_aidl_ensure_ready;
    ops.release_idle_lease = c4_aidl_release_idle_lease;
    ops.shutdown = c4_aidl_shutdown;
    ops.enum_sensors = c4_aidl_enum_sensors;
    ops.fill_hal_status = c4_aidl_fill_hal_status;
    ops.configure_stream = c4_aidl_configure_stream;
    ops.stop_stream = c4_aidl_stop_stream;
    ops.route_zoom = c4_aidl_route_zoom;
    ops.submit_frame = c4_aidl_submit_frame;
    ops.capture_still_v2 = c4_aidl_capture_still_v2;
    ops.get_latest_hw_meta = c4_aidl_get_latest_hw_meta;
    ops.fill_hw_diag = c4_aidl_fill_hw_diag;
    ops.yield_for_route_b = c4_aidl_yield_route_b;
    ops.reacquire_after_route_b = c4_aidl_reacquire_route_b;
    ops.format_summary = c4_aidl_format_summary;
    ops.active_dps_jobs = c4_aidl_active_dps_jobs;
    ops.cancel_warmup = c4_aidl_cancel_warmup;
    ops.clear_cancel_warmup = c4_aidl_clear_cancel_warmup;
    return ops;
}

struct ServerThreadCtx {
    DijunCamServerCore *core;
    std::string sock_path;
    volatile sig_atomic_t *stop;
};

void *server_thread_fn(void *vp)
{
    auto *sc = static_cast<ServerThreadCtx *>(vp);
    (void)sc->core->RunLoop(sc->sock_path.c_str(), true, sc->stop);
    return nullptr;
}

/* ==================== T2: Zero CPU Fake Algorithms Runtime Proof ==================== */

void test_t2_zero_cpu_fake_algos(const char *td)
{
    const std::string sock = std::string(td) + "/c4_t2_cam.v1";
    const std::string cap_d = std::string(td) + "/c4_t2_caps";
    const std::string st_p = std::string(td) + "/c4_t2_active.state";
    const std::string sum_p = std::string(td) + "/c4_t2_summary.txt";
    (void)mkdir(cap_d.c_str(), 0755);
    setenv("DIJUN_CAMERA_ACTIVE_STATE_PATH", st_p.c_str(), 1);
    setenv("DIJUN_CAM_HOST_SUMMARY_PATH", sum_p.c_str(), 1);

    MockWaveC4Aidl mock{};
    DijunCamAidlOps ops = make_c4_aidl_ops();
    DijunCamServerCore core;
    C4CHECK(core.InitAidlBackend(&ops, &mock, cap_d.c_str(), false) == 0, "T2 InitAidlBackend standby");

    volatile sig_atomic_t stop = 0;
    ServerThreadCtx sctx{&core, sock, &stop};
    pthread_t th = 0;
    C4CHECK(pthread_create(&th, nullptr, server_thread_fn, &sctx) == 0, "T2 start server");
    for (int i = 0; i < 60 && access(sock.c_str(), F_OK) != 0; ++i) usleep(10000);

    DijunCamClientSession cli;
    C4CHECK(cli.Connect(sock.c_str()) == 0, "T2 connect");
    struct dijun_cam_acquire_resp aresp{};
    C4CHECK(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp) == 0, "T2 acquire");
    C4CHECK(cli.ConfigureStreams(160u, 120u, 160u, 120u, true, DIJUN_CAM_WIRE_FMT_NV12) == 0, "T2 configure");

    /* T2a: Non-default Hald8Color style + filter -> QueueFrame NV12 pixels MUST be bit-identical (0 CPU LUT/filter) */
    struct dijun_cam_settings cs{};
    cs.session_id = aresp.session_id;
    cs.ae_mode = 1u; cs.af_mode = 4u; cs.awb_mode = 1u; cs.fps_min = 15; cs.fps_max = 30;
    cs.zoom_ratio_x100 = 100u;
    cs.hald8_color_style_set = 1u;
    cs.hald8_color_color_style = DIJUN_HALD8_COLOR_STYLE_VIVID;
    cs.filter_type = 3u;
    cs.filter_type_set = 1u;
    cs.operation_mode = 2u; /* Portrait */
    cs.virtual_aperture = 1.4f;
    C4CHECK(cli.UpdateSettings(cs) == 0, "T2a UpdateSettings portrait+vivid+filter");

    const uint32_t w = 160u, h = 120u, stride = 256u;
    const size_t nv12_bytes = static_cast<size_t>(stride) * h * 3u / 2u;
    int mfd = make_memfd("c4_t2_q", nv12_bytes);
    int efd = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
    struct dijun_cam_frame_meta fmeta{};
    int out_d = -1, out_rf = -1;
    C4CHECK(cli.QueueFrameZeroCopy(1u, w, h, static_cast<uint32_t>(nv12_bytes), mfd, efd, &out_d, &out_rf, &fmeta, stride) == 0,
            "T2a QueueFrameZeroCopy ok");
    if (out_rf >= 0) close(out_rf);
    if (out_d >= 0) close(out_d);

    std::vector<uint8_t> got_nv12(nv12_bytes);
    C4CHECK(pread(mfd, got_nv12.data(), nv12_bytes, 0) == static_cast<ssize_t>(nv12_bytes), "T2a readback nv12");
    pthread_mutex_lock(&mock.mu);
    const bool preview_bit_identical = (got_nv12 == mock.last_nv12_written);
    pthread_mutex_unlock(&mock.mu);
    C4CHECK(preview_bit_identical, "T2a QueueFrame NV12 bit-identical (zero CPU soft LUT/filter mutation)");
    C4CHECK(fmeta.applied_hald8_color_style == DIJUN_HALD8_COLOR_STYLE_VIVID,
            "T2a Hald8Color style metadata cleanly forwarded without CPU LUT");

    /* QuickView with Vivid+Filter also leaves NV12 bit-identical */
    struct dijun_cam_quickview_resp qv{};
    const size_t qv_bytes = static_cast<size_t>(dijun_cam_align256(w)) * h * 3u / 2u;
    int qfd = make_memfd("c4_t2_qv", qv_bytes);
    int qefd = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
    int qout = -1, qrf = -1;
    C4CHECK(cli.CaptureStage1QuickView(2u, w, h, static_cast<uint32_t>(qv_bytes), w, h, qfd, qefd, &qout, &qrf, &qv) == 0,
            "T2a CaptureStage1QuickView ok");
    if (qrf >= 0) close(qrf);
    if (qout >= 0) close(qout);
    std::vector<uint8_t> got_qv(qv_bytes);
    C4CHECK(pread(qfd, got_qv.data(), qv_bytes, 0) == static_cast<ssize_t>(qv_bytes), "T2a readback qv");
    pthread_mutex_lock(&mock.mu);
    const bool qv_bit_identical = (got_qv == mock.last_nv12_written);
    pthread_mutex_unlock(&mock.mu);
    C4CHECK(qv_bit_identical, "T2a QuickView NV12 bit-identical (zero CPU soft LUT)");
    close(qefd);
    close(qfd);
    close(mfd);
    close(efd);

    /* T2b: Portrait bokeh + >=20x zoom NV12 CaptureStill produces identical JPEG to raw unmodified NV12 */
    cs.zoom_ratio_x100 = 2500u; /* >=20x */
    C4CHECK(cli.UpdateSettings(cs) == 0, "T2b UpdateSettings portrait+25x");
    int jfd = -1;
    struct dijun_cam_still_resp sresp{};
    C4CHECK(cli.CaptureStill(3u, w, h, 90u, false, nullptr, &jfd, &sresp, 0u) == 0 && jfd >= 0,
            "T2b CaptureStill portrait+25x ok");
    std::vector<uint8_t> cap_jpeg(sresp.jpeg_bytes);
    C4CHECK(pread(jfd, cap_jpeg.data(), cap_jpeg.size(), 0) == static_cast<ssize_t>(cap_jpeg.size()), "T2b readback jpeg");
    close(jfd);

    /* Compare against independent encode of exact hardware NV12 (proves 0 ellipse bokeh & 0 20x unsharp) */
    std::vector<uint8_t> raw_nv12;
    pthread_mutex_lock(&mock.mu);
    raw_nv12 = mock.last_nv12_written;
    pthread_mutex_unlock(&mock.mu);
    std::vector<uint8_t> ref_jpeg(cap_jpeg.size() + 4096u);
    struct dijun_jpeg_exif_info exif{};
    exif.orientation_deg = 90;
    exif.exposure_us = 10000u;
    exif.iso_speed = 100u;
    exif.sensor_id = 0u;
    size_t ref_sz = 0u;
    const uint32_t cap_stride = dijun_cam_align256(w);
    C4CHECK(dijun_nv12_encode_jpeg_with_exif(
                raw_nv12.data(), w, h, cap_stride, 90u, &exif, ref_jpeg.data(), ref_jpeg.size(), &ref_sz) == 0,
            "T2b independent reference JPEG encode ok");
    /* Strip SOS scan data from both and verify byte-identical DCT payload! */
    auto find_sos = [](const std::vector<uint8_t> &v, size_t n) -> size_t {
        for (size_t i = 0; i + 1 < n; ++i) {
            if (v[i] == 0xFFu && v[i + 1] == 0xDAu) return i;
        }
        return n;
    };
    size_t cap_sos = find_sos(cap_jpeg, cap_jpeg.size());
    size_t ref_sos = find_sos(ref_jpeg, ref_sz);
    C4CHECK(cap_sos < cap_jpeg.size() && ref_sos < ref_sz &&
            (cap_jpeg.size() - cap_sos) == (ref_sz - ref_sos) &&
            memcmp(cap_jpeg.data() + cap_sos, ref_jpeg.data() + ref_sos, cap_jpeg.size() - cap_sos) == 0,
            "T2b Portrait + 25x JPEG scan payload byte-identical to raw HW NV12 (0 CPU bokeh/unsharp/LUT)");

    /* T2c: Native 0x21 BLOB JPEG passthrough preserves APP15 marker & zero soft-JPEG re-encode */
    mock.emit_native_blob_jpeg.store(true, std::memory_order_release);
    int bfd = -1;
    struct dijun_cam_still_resp bresp{};
    C4CHECK(cli.CaptureStill(4u, w, h, 90u, false, nullptr, &bfd, &bresp, 0u) == 0 && bfd >= 0,
            "T2c Native 0x21 BLOB CaptureStill ok");
    std::vector<uint8_t> got_blob(bresp.jpeg_bytes);
    C4CHECK(pread(bfd, got_blob.data(), got_blob.size(), 0) == static_cast<ssize_t>(got_blob.size()),
            "T2c readback blob jpeg");
    close(bfd);
    const std::string blob_str(reinterpret_cast<const char *>(got_blob.data()), got_blob.size());
    C4CHECK(blob_str.find("MIVI_C4_BLOB_PASSTHROUGH") != std::string::npos,
            "T2c Native 0x21 BLOB APP15 marker preserved verbatim (zero decode->CPU-fake->soft-JPEG re-encode)");
    mock.emit_native_blob_jpeg.store(false, std::memory_order_release);

    /* T2d: Night DPS calls submit_frame strictly ONCE (zero 4-frame CPU weighted night blend!).
     * Enqueue a fresh Night Stage-1 QuickView at 1x (T2b's 25x zoom switch properly cancelled T2a's wide job). */
    cs.zoom_ratio_x100 = 100u;
    cs.dps_mivi_mode = 2u; /* force_supernight */
    cs.operation_mode = 4u; /* Night */
    C4CHECK(cli.UpdateSettings(cs) == 0, "T2d UpdateSettings Night MIVI");
    struct dijun_cam_quickview_resp qv_night{};
    int qfd_n = make_memfd("c4_t2d_qv", qv_bytes);
    int qefd_n = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
    int qout_n = -1, qrf_n = -1;
    C4CHECK(cli.CaptureStage1QuickView(5u, w, h, static_cast<uint32_t>(qv_bytes), w, h, qfd_n, qefd_n, &qout_n, &qrf_n, &qv_night) == 0,
            "T2d Night Stage-1 QuickView ok");
    if (qrf_n >= 0) close(qrf_n);
    if (qout_n >= 0) close(qout_n);
    close(qefd_n);
    close(qfd_n);
    const int submits_before = mock.submit_frame_calls.load(std::memory_order_acquire);
    struct dijun_cam_dps_done_msg dresp{};
    int dfd = -1, drf = -1;
    const int dps_rc = cli.ProcessImageStage2(qv_night.image_id, &dfd, &drf, &dresp);
    if (dps_rc != 0) {
        fprintf(stderr, "[DIAG] T2d ProcessImageStage2(id='%s') rc=%d dfd=%d\n", qv_night.image_id, dps_rc, dfd);
    }
    C4CHECK(dps_rc == 0 && dfd >= 0, "T2d ProcessImageStage2 ok");
    if (drf >= 0) close(drf);
    if (dfd >= 0) close(dfd);
    const int submits_delta = mock.submit_frame_calls.load(std::memory_order_acquire) - submits_before;
    C4CHECK(submits_delta == 1 && dresp.mivi_merged_frames == 1u,
            "T2d Night DPS invoked submit_frame strictly 1x (zero 4-frame CPU fake night blend)");

    C4CHECK(cli.ReleaseSession(0) == 0, "T2 release");
    cli.Disconnect();
    __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
    pthread_join(th, nullptr);
    (void)unlink(sock.c_str());
    (void)unlink(st_p.c_str());
    (void)unlink(sum_p.c_str());
}

/* ==================== T3: 0-Process / 0-Zombie / 0-UDS / 0-FD Idle Reclaim ==================== */

int e2e_mock_mount(const char *dir, uint32_t *maj, void *)
{
    (void)mkdir(dir, 0755);
    if (maj) *maj = 511u;
    return 0;
}
int e2e_mock_umount(const char *dir, void *)
{
    (void)rmdir(dir);
    return 0;
}
int e2e_mock_probe(const char *, const char *, void *) { return 0; }
void e2e_mock_log(const char *, void *) {}

struct StressWorkerArg {
    struct cam_prov_ctrl *ctrl;
    int idx;
    int acq_rc;
    int rel_rc;
    uint64_t lid;
    std::atomic<int> *released_cnt;
    std::atomic<bool> *allow_exit;
};

void *stress_worker_fn(void *vp)
{
    auto *a = static_cast<StressWorkerArg *>(vp);
    char tag[24];
    snprintf(tag, sizeof(tag), "c4_thr_%02d", a->idx);
    a->acq_rc = cam_prov_ctrl_acquire(a->ctrl, tag, &a->lid, nullptr);
    if (a->acq_rc == 0) {
        usleep(5000);
        a->rel_rc = cam_prov_ctrl_release(a->ctrl, a->lid);
    }
    /* Keep the spawning worker thread alive until Layer-4 idle-timeout reclaim
     * completes so Linux per-thread PR_SET_PDEATHSIG(SIGTERM) never races ahead
     * of Layer-4's own idle reaper. */
    a->released_cnt->fetch_add(1, std::memory_order_acq_rel);
    while (!a->allow_exit->load(std::memory_order_acquire)) {
        usleep(5000);
    }
    return nullptr;
}

void test_t3_zero_process_reclaim_and_stress(const char *td)
{
    /* T3a: Real fork/exec Layer-4 controller + 8-thread concurrent stress + idle peer UDS reap */
    const std::string root = std::string(td) + "/c4_t3a";
    (void)mkdir(root.c_str(), 0755);
    const std::string binderfs = root + "/binderfs";
    const std::string sock = root + "/cam_provider.v1";
    const std::string hal_so = root + "/hal.so";
    const std::string mialgo_so = root + "/mialgo.so";
    const std::string stub_bin = root + "/sleep_stub.sh";
    write_text_file(hal_so.c_str(), "ELF", 0644);
    write_text_file(mialgo_so.c_str(), "ELF", 0644);
    write_text_file(stub_bin.c_str(), "#!/bin/sh\nexec /usr/bin/sleep 30\n", 0755);

    struct cam_prov_config cfg{};
    cam_prov_config_init_defaults(&cfg);
    cfg.enable = true;
    cfg.backend_mode = CAM_PROV_MODE_AIDL_DUAL;
    cfg.isolate_mount_ns = false;
    cfg.require_mivi_plugins = false;
    cfg.require_gcb_probe = false;
    cfg.idle_timeout_ms = 80u;
    cfg.idle_peer_timeout_ms = 50u;
    cfg.stop_grace_ms = 500u;
    cfg.start_timeout_ms = 3000u;
    snprintf(cfg.binderfs_mount_dir, sizeof(cfg.binderfs_mount_dir), "%s", binderfs.c_str());
    snprintf(cfg.control_sock_path, sizeof(cfg.control_sock_path), "%s", sock.c_str());
    snprintf(cfg.servicemanager_bin, sizeof(cfg.servicemanager_bin), "%s", stub_bin.c_str());
    snprintf(cfg.vndservicemanager_bin, sizeof(cfg.vndservicemanager_bin), "%s", stub_bin.c_str());
    snprintf(cfg.allocator_bin, sizeof(cfg.allocator_bin), "%s", stub_bin.c_str());
    snprintf(cfg.gcb_bin, sizeof(cfg.gcb_bin), "%s", stub_bin.c_str());
    snprintf(cfg.provider_bin, sizeof(cfg.provider_bin), "%s", stub_bin.c_str());
    snprintf(cfg.hal_core_so, sizeof(cfg.hal_core_so), "%s", hal_so.c_str());
    snprintf(cfg.mialgo_so, sizeof(cfg.mialgo_so), "%s", mialgo_so.c_str());

    struct cam_prov_sys_ops ops{};
    cam_prov_default_sys_ops(&ops);
    ops.mount_binderfs = e2e_mock_mount;
    ops.umount_binderfs = e2e_mock_umount;
    ops.probe_aidl_service = e2e_mock_probe;
    ops.log_line = e2e_mock_log;

    struct cam_prov_ctrl ctrl{};
    C4CHECK(cam_prov_ctrl_init(&ctrl, &cfg, &ops, nullptr) == 0, "T3a ctrl_init real fork ops");

    enum { NTHR = 8 };
    pthread_t th[NTHR]{};
    StressWorkerArg args[NTHR]{};
    std::atomic<int> released_cnt{0};
    std::atomic<bool> allow_exit{false};
    for (int i = 0; i < NTHR; ++i) {
        args[i].ctrl = &ctrl;
        args[i].idx = i;
        args[i].acq_rc = -1;
        args[i].rel_rc = -1;
        args[i].released_cnt = &released_cnt;
        args[i].allow_exit = &allow_exit;
        C4CHECK(pthread_create(&th[i], nullptr, stress_worker_fn, &args[i]) == 0, "T3a spawn stress thread");
    }
    const uint64_t t_rel = mono_ms();
    while (released_cnt.load(std::memory_order_acquire) < NTHR && (mono_ms() - t_rel) < 5000ULL) {
        usleep(5000);
    }
    C4CHECK(released_cnt.load(std::memory_order_acquire) == NTHR, "T3a all 8 stress threads completed acquire+release");

    struct cam_prov_snapshot snap{};
    cam_prov_ctrl_get_snapshot(&ctrl, &snap);
    C4CHECK(snap.start_count == 1ULL && snap.active_leases == 0u,
            "T3a single-flight start_count == 1 & active_leases == 0");

    /* Wait past idle_timeout_ms (80ms) and tick until Layer-4 reclaims all real children */
    const uint64_t t0 = mono_ms();
    while (mono_ms() - t0 < 2000ULL) {
        (void)cam_prov_ctrl_tick(&ctrl);
        cam_prov_ctrl_get_snapshot(&ctrl, &snap);
        if (snap.state == CAM_PROV_STATE_IDLE && snap.resident_procs == 0u) break;
        usleep(15000);
    }
    allow_exit.store(true, std::memory_order_release);
    for (int i = 0; i < NTHR; ++i) {
        pthread_join(th[i], nullptr);
        C4CHECK(args[i].acq_rc == 0 && args[i].rel_rc == 0, "T3a thread acquire+release ok");
    }
    C4CHECK(snap.state == CAM_PROV_STATE_IDLE && snap.resident_procs == 0u && !snap.binderfs_mounted,
            "T3a Layer-4 idle timeout reclaimed to 0 resident processes & unmounted binderfs");
    if (snap.reclaim_count < 1ULL) {
        fprintf(stderr, "[DIAG] T3a snap: state=%d resident=%u reclaim=%llu consec_fail=%u last_err=%d\n",
                (int)snap.state, snap.resident_procs, (unsigned long long)snap.reclaim_count,
                snap.consec_failures, snap.last_start_err);
    }
    C4CHECK(snap.reclaim_count >= 1ULL, "T3a reclaim_count >= 1");

    /* Assert zero lingering zombie child processes */
    int wst = 0;
    pid_t zpid = waitpid(-1, &wst, WNOHANG);
    C4CHECK(zpid <= 0, "T3a zero zombie children left after reclaim");

    /* Idle UDS peer timeout reaping (0 lingering stale UDS connections) */
    int lock_fd = -1;
    int lfd = cam_prov_open_listen_socket_locked(sock.c_str(), false, &lock_fd);
    C4CHECK(lfd >= 0 && lock_fd >= 0, "T3a open listen socket");
    struct cam_prov_sock_server srv{};
    C4CHECK(cam_prov_sock_server_init_locked(&srv, &ctrl, lfd, true, lock_fd, sock.c_str()) == 0,
            "T3a sock server init");

    int idle_cli[3] = { -1, -1, -1 };
    struct sockaddr_un su{};
    su.sun_family = AF_UNIX;
    snprintf(su.sun_path, sizeof(su.sun_path), "%s", sock.c_str());
    for (int i = 0; i < 3; ++i) {
        idle_cli[i] = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        C4CHECK(idle_cli[i] >= 0 && connect(idle_cli[i], reinterpret_cast<struct sockaddr *>(&su), sizeof(su)) == 0,
                "T3a connect idle peer");
    }
    (void)cam_prov_sock_server_poll_once(&srv, 20);
    C4CHECK(cam_prov_sock_server_active_peers(&srv) == 3u, "T3a 3 idle peers accepted");
    usleep(80000); /* > idle_peer_timeout_ms (50ms) */
    (void)cam_prov_sock_server_poll_once(&srv, 20);
    C4CHECK(cam_prov_sock_server_active_peers(&srv) == 0u,
            "T3a idle UDS peer reaper closed all 3 stale connections -> active_peers == 0");
    for (int i = 0; i < 3; ++i) {
        if (idle_cli[i] >= 0) close(idle_cli[i]);
    }
    cam_prov_sock_server_close(&srv);
    cam_prov_ctrl_destroy(&ctrl);
    (void)unlink(hal_so.c_str());
    (void)unlink(mialgo_so.c_str());
    (void)unlink(stub_bin.c_str());
    (void)unlink(sock.c_str());
    (void)unlink((sock + ".lock").c_str());
    (void)rmdir(binderfs.c_str());
    (void)rmdir(root.c_str());

    /* T3b: DijunCamServerCore + DijunHald8ColorSessionArbiter 0-resident standby & Route-B yield reclaim */
    const std::string sock_b = std::string(td) + "/c4_t3b_cam.v1";
    const std::string cap_b = std::string(td) + "/c4_t3b_caps";
    const std::string dcim_b = std::string(td) + "/c4_t3b_dcim";
    const std::string gal_b = std::string(td) + "/c4_t3b_gal";
    const std::string idx_b = std::string(td) + "/c4_t3b_idx.tsv";
    const std::string st_b = std::string(td) + "/c4_t3b_active.state";
    const std::string sum_b = std::string(td) + "/c4_t3b_summary.txt";
    (void)mkdir(cap_b.c_str(), 0755);
    (void)mkdir(dcim_b.c_str(), 0755);
    (void)mkdir(gal_b.c_str(), 0755);
    setenv("DIJUN_CAMERA_ACTIVE_STATE_PATH", st_b.c_str(), 1);
    setenv("DIJUN_CAM_HOST_SUMMARY_PATH", sum_b.c_str(), 1);

    MockWaveC4Aidl mock{};
    DijunCamAidlOps aops = make_c4_aidl_ops();
    DijunCamServerCore core;
    C4CHECK(core.InitAidlBackend(&aops, &mock, cap_b.c_str(), false) == 0, "T3b server standby init");
    C4CHECK(mock.ensure_ready_calls.load() == 0 && core.active_client_count() == 0u,
            "T3b boot standby holds 0 provider leases & 0 clients");

    volatile sig_atomic_t stop = 0;
    ServerThreadCtx sctx{&core, sock_b, &stop};
    pthread_t sth = 0;
    C4CHECK(pthread_create(&sth, nullptr, server_thread_fn, &sctx) == 0, "T3b start server");
    for (int i = 0; i < 60 && access(sock_b.c_str(), F_OK) != 0; ++i) usleep(10000);

    /* Route A acquire -> release -> releases idle provider lease & active_client_count == 0 */
    {
        DijunCamClientSession cli;
        C4CHECK(cli.Connect(sock_b.c_str()) == 0, "T3b Route A connect");
        struct dijun_cam_acquire_resp aresp{};
        C4CHECK(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp) == 0, "T3b Route A acquire");
        C4CHECK(wait_state_eq(st_b, "1\n"), "T3b camera_active.state == 1 during Route A");
        C4CHECK(cli.ReleaseSession(0) == 0, "T3b Route A release");
        cli.Disconnect();
    }
    C4CHECK(wait_state_eq(st_b, "0\n"), "T3b camera_active.state == 0 after Route A release");
    for (int i = 0; i < 40 && core.active_client_count() != 0u; ++i) usleep(10000);
    C4CHECK(core.active_client_count() == 0u, "T3b active_client_count == 0 after Route A disconnect");
    C4CHECK(core.idle_lease_reclaim_count() >= 1u && mock.release_idle_calls.load() >= 1,
            "T3b Route A release triggered idle provider lease reclaim");
    C4CHECK(core.tof_idle_cleanup_count() >= 1u, "T3b idle ToF poweroff invoked");

    /* Route B acquire -> yield via DijunHald8ColorSessionArbiter: immediate UDS disconnect & NO eager respawn */
    const int reacquire_before = mock.reacquire_route_b_calls.load();
    {
        DijunHald8ColorSessionArbiter arb;
        struct dijun_hald8_color_arb_cfg acfg{};
        acfg.cam_sock_path = sock_b.c_str();
        acfg.shared_dcim_dir = dcim_b.c_str();
        acfg.hmos_gallery_dir = gal_b.c_str();
        acfg.gallery_index_path = idx_b.c_str();
        acfg.screen_lock_yield_ms = 3000u;
        C4CHECK(arb.Init(&acfg) == 0, "T3b arbiter init");
        C4CHECK(arb.NotifyContainerAppState("com.android.camera", true, 0u) == 0,
                "T3b arbiter Route B acquire (<120ms)");
        C4CHECK(arb.stats().state == DIJUN_HALD8_COLOR_ARB_ACTIVE_HALD8_COLOR, "T3b arbiter state == ACTIVE_HALD8_COLOR");
        C4CHECK(arb.NotifyContainerAppState("com.android.camera", false, 0u) == 0,
                "T3b arbiter Route B yield");
        const auto ast = arb.stats();
        C4CHECK(ast.state == DIJUN_HALD8_COLOR_ARB_IDLE_HMOS_A && ast.active_route_b_sid == 0ULL &&
                ast.last_yield_handover_us < 120000ULL,
                "T3b arbiter yielded Route B in <120ms");
        for (int i = 0; i < 40 && core.active_client_count() != 0u; ++i) usleep(10000);
        C4CHECK(core.active_client_count() == 0u,
                "T3b arbiter immediately closed UDS on yield -> active_client_count == 0");
        C4CHECK(mock.reacquire_route_b_calls.load() == reacquire_before,
                "T3b Route B yield with 0 waiting Route A clients does NOT eagerly respawn provider");
        arb.Shutdown();
    }
    C4CHECK(wait_state_eq(st_b, "0\n"), "T3b camera_active.state == 0 after Route B yield");

    __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
    pthread_join(sth, nullptr);
    (void)unlink(sock_b.c_str());
    (void)unlink(st_b.c_str());
    (void)unlink(sum_b.c_str());
    (void)unlink(idx_b.c_str());
    (void)rmdir(cap_b.c_str());
    (void)rmdir(dcim_b.c_str());
    (void)rmdir(gal_b.c_str());
}

/* ==================== T4: xr_tuning 6-Bin Contract & Zero Host-Home Path Hardcoding ==================== */

void test_t4_xr_tuning_contract_and_hygiene(const char *bsp_root)
{
    if (!bsp_root || !bsp_root[0]) return;
    const std::string packer_p =
        std::string(bsp_root) + "/bsp/camera-daemon/scripts/extract_and_pack_camera_mivi_erofs.py";
    const std::string gate_p =
        std::string(bsp_root) + "/bsp/camera-daemon/scripts/verify_camera_mivi_closure_gate.py";
    const std::string s1_p =
        std::string(bsp_root) + "/bsp/camera-daemon/scripts/build_and_gate_cam_s1_arm64.py";
    const std::string s2_p =
        std::string(bsp_root) + "/bsp/camera-daemon/scripts/build_and_gate_cam_s2_arm64.py";

    const std::string ptxt = read_text_file(packer_p);
    const std::string gtxt = read_text_file(gate_p);
    const std::string s1txt = read_text_file(s1_p);
    const std::string s2txt = read_text_file(s2_p);

    const char *kBins[6] = {
        "xr_default.bin",
        "xr_dijun_ofilm_imx858_tele.bin",
        "xr_dijun_ofilm_ovx9100_wide.bin",
        "xr_dijun_ofilm_s5kjn1_ultra_wide.bin",
        "xr_dijun_semco_imx858_tele.bin",
        "xr_dijun_sunny_ov32b_front.bin",
    };
    for (int i = 0; i < 6; ++i) {
        C4CHECK(ptxt.find(kBins[i]) != std::string::npos, "T4 packer defines canonical xr_tuning bin");
    }
    C4CHECK(ptxt.find("EXPECTED_XR_TUNING_TOTAL_BYTES = 16_175_160") != std::string::npos,
            "T4 packer pins exact 16,175,160 B OS4.0.5.0 xr_tuning invariant");
    C4CHECK(gtxt.find("verify_xr_tuning_consolidation_closure") != std::string::npos,
            "T4 closure gate wires verify_xr_tuning_consolidation_closure");
    const std::string forbid_home = std::string("/") + "home" + "/";
    C4CHECK(ptxt.find(forbid_home) == std::string::npos &&
            gtxt.find(forbid_home) == std::string::npos &&
            s1txt.find(forbid_home) == std::string::npos &&
            s2txt.find(forbid_home) == std::string::npos,
            "T4 zero hardcoded host home paths in camera-daemon scripts");
}

/* ==================== No-op Torch Hooks for T5 & T6 Daemon Tests ==================== */

int c4_noop_torch_set(int, uint32_t) { return 0; }
int c4_noop_torch_set_level(float, uint32_t *out_ma) { if (out_ma) *out_ma = 0u; return 0; }
int c4_noop_torch_set_busy(int) { return 0; }
int c4_noop_torch_set_cb(OHOS::HDI::Camera::DijunTorchEvtCb, void *) { return 0; }

/* ==================== T5 (R1 P0-1): In-Flight DPS Deferred Reclaim ==================== */

void test_t5_dps_deferred_reclaim_lifecycle(const char *td)
{
    using namespace OHOS::HDI;
    using namespace OHOS::HDI::Camera;
    using OHOS::sptr;

    DijunTorchDynApi::Instance().ConfigureTestHooks(
        c4_noop_torch_set, c4_noop_torch_set_level, c4_noop_torch_set_busy, c4_noop_torch_set_cb);

    const std::string sock = std::string(td) + "/c4_t5_cam.v1";
    const std::string cap_d = std::string(td) + "/c4_t5_caps";
    const std::string st_p = std::string(td) + "/c4_t5_active.state";
    const std::string sum_p = std::string(td) + "/c4_t5_summary.txt";
    (void)mkdir(cap_d.c_str(), 0755);
    setenv("DIJUN_CAMERA_ACTIVE_STATE_PATH", st_p.c_str(), 1);
    setenv("DIJUN_CAM_HOST_SUMMARY_PATH", sum_p.c_str(), 1);
    unsetenv("DIJUN_CAM_DPS_JOB_TIMEOUT_MS");

    MockWaveC4Aidl mock{};
    DijunCamAidlOps ops = make_c4_aidl_ops();
    DijunCamServerCore core;
    C4CHECK(core.InitAidlBackend(&ops, &mock, cap_d.c_str(), false) == 0, "T5 server standby init");

    volatile sig_atomic_t stop = 0;
    ServerThreadCtx sctx{&core, sock, &stop};
    pthread_t sth = 0;
    C4CHECK(pthread_create(&sth, nullptr, server_thread_fn, &sctx) == 0, "T5 start server");
    for (int i = 0; i < 60 && access(sock.c_str(), F_OK) != 0; ++i) usleep(10000);

    const uint32_t w = 160u, h = 120u;
    const size_t qv_bytes = static_cast<size_t>(dijun_cam_align256(w)) * h * 3u / 2u;
    auto capture_stage1 = [&](DijunCamClientSession &cli, uint32_t seq, std::string *out_id) -> bool {
        if (cli.ConfigureStreams(w, h, w, h, true, DIJUN_CAM_WIRE_FMT_NV12) != 0) return false;
        int qfd = make_memfd("c4_t5_qv", qv_bytes);
        int qefd = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
        int qout = -1, qrf = -1;
        struct dijun_cam_quickview_resp qv{};
        int rc = cli.CaptureStage1QuickView(seq, w, h, static_cast<uint32_t>(qv_bytes), w, h, qfd, qefd, &qout, &qrf, &qv);
        if (qrf >= 0) close(qrf);
        if (qout >= 0) close(qout);
        if (qefd >= 0) close(qefd);
        if (qfd >= 0) close(qfd);
        if (rc == 0 && out_id) *out_id = qv.image_id;
        return rc == 0 && qv.image_id[0] != '\0';
    };

    {
        DijunCamClientSession cli;
        cli.SetSocketPath(sock.c_str());
        DijunCameraHostImpl host(&cli);
        DijunImageProcessServiceImpl img_svc(&cli, host.session_ctrl());
        sptr<HdiBase> img_sess_base;
        C4CHECK(img_svc.CreateImageProcessSession(0, nullptr, img_sess_base) == 0 && img_sess_base.GetRefPtr() != nullptr,
                "T5 create image process session");
        auto *img_sess = static_cast<DijunImageProcessSessionImpl *>(img_sess_base.GetRefPtr());

        /* T5a: Capture DPS -> immediate Close() MUST NOT kill DPS -> ProcessImage completes -> auto reclaim to 0 */
        sptr<HdiBase> dev_a;
        C4CHECK(host.OpenCamera("device/0", nullptr, dev_a) == 0 && dev_a.GetRefPtr() != nullptr, "T5a OpenCamera");
        std::string id_a;
        C4CHECK(capture_stage1(cli, 1u, &id_a), "T5a CaptureStage1QuickView");
        img_sess->EnqueuePendingImage(id_a);
        const int rel_before_a = mock.release_idle_calls.load(std::memory_order_acquire);
        C4CHECK(static_cast<DijunCameraDeviceImpl *>(dev_a.GetRefPtr())->Close() == 0, "T5a Close during DPS");
        dev_a = nullptr;

        C4CHECK(cli.session_id() == 0ULL, "T5a foreground session released on Close");
        C4CHECK(cli.is_connected(), "T5a UDS kept alive while DPS is in flight");
        C4CHECK(host.session_ctrl()->DeferredDisconnectPending(), "T5a daemon deferred disconnect armed");
        C4CHECK(core.deferred_idle_reclaim_pending() && core.active_dps_jobs_count() >= 1u,
                "T5a server deferred idle lease reclaim armed for active DPS");
        C4CHECK(mock.release_idle_calls.load(std::memory_order_acquire) == rel_before_a,
                "T5a provider lease NOT released while DPS is active");
        usleep(40000);
        C4CHECK(mock.release_idle_calls.load(std::memory_order_acquire) == rel_before_a && cli.is_connected(),
                "T5a DPS still alive after 40ms with Close already finished");

        C4CHECK(img_sess->ProcessImage(id_a) == 0 && img_sess->completed_count() == 1u,
                "T5a Stage-2 ProcessImage succeeds after Close()");
        for (int i = 0; i < 40 && (cli.is_connected() || core.active_client_count() != 0u ||
                                   mock.release_idle_calls.load(std::memory_order_acquire) <= rel_before_a); ++i) {
            usleep(10000);
        }
        C4CHECK(mock.release_idle_calls.load(std::memory_order_acquire) == rel_before_a + 1,
                "T5a provider lease auto-released after DPS completion");
        C4CHECK(!core.deferred_idle_reclaim_pending() && core.active_dps_jobs_count() == 0u,
                "T5a server deferred flag cleared & active DPS == 0");
        C4CHECK(!cli.is_connected() && !host.session_ctrl()->DeferredDisconnectPending() &&
                core.active_client_count() == 0u,
                "T5a UDS auto-disconnected to 0 after DPS completion");

        /* T5b: Reopen camera DURING deferred reclaim -> safely cancels defer & survives DPS finish */
        sptr<HdiBase> dev_b1;
        C4CHECK(host.OpenCamera("device/0", nullptr, dev_b1) == 0, "T5b OpenCamera #1");
        std::string id_b;
        C4CHECK(capture_stage1(cli, 2u, &id_b), "T5b CaptureStage1QuickView");
        img_sess->EnqueuePendingImage(id_b);
        const int rel_before_b = mock.release_idle_calls.load(std::memory_order_acquire);
        C4CHECK(static_cast<DijunCameraDeviceImpl *>(dev_b1.GetRefPtr())->Close() == 0, "T5b Close #1 (deferred)");
        dev_b1 = nullptr;
        C4CHECK(cli.is_connected() && host.session_ctrl()->DeferredDisconnectPending() &&
                core.deferred_idle_reclaim_pending(),
                "T5b deferred reclaim active before reopen");

        sptr<HdiBase> dev_b2;
        C4CHECK(host.OpenCamera("device/0", nullptr, dev_b2) == 0 && dev_b2.GetRefPtr() != nullptr,
                "T5b OpenCamera #2 during deferred reclaim succeeds");
        const uint64_t sid_b2 = cli.session_id();
        C4CHECK(sid_b2 != 0ULL && !host.session_ctrl()->DeferredDisconnectPending() &&
                !core.deferred_idle_reclaim_pending(),
                "T5b reopen canceled deferred reclaim & reused live session");
        C4CHECK(img_sess->ProcessImage(id_b) == 0 && img_sess->completed_count() == 2u,
                "T5b background DPS completes cleanly while reopened camera is active");
        C4CHECK(cli.is_connected() && cli.session_id() == sid_b2 &&
                mock.release_idle_calls.load(std::memory_order_acquire) == rel_before_b,
                "T5b completing background DPS does NOT kill reopened camera or lease");
        C4CHECK(static_cast<DijunCameraDeviceImpl *>(dev_b2.GetRefPtr())->Close() == 0, "T5b Close #2");
        dev_b2 = nullptr;
        for (int i = 0; i < 40 && (cli.is_connected() || core.active_client_count() != 0u ||
                                   mock.release_idle_calls.load(std::memory_order_acquire) <= rel_before_b); ++i) {
            usleep(10000);
        }
        C4CHECK(!cli.is_connected() && core.active_client_count() == 0u &&
                mock.release_idle_calls.load(std::memory_order_acquire) == rel_before_b + 1,
                "T5b closing reopened camera cleanly reclaims lease & UDS to 0");

        /* T5c: DPS failure path -> still reclaims provider lease & UDS to 0 */
        sptr<HdiBase> dev_c;
        C4CHECK(host.OpenCamera("device/0", nullptr, dev_c) == 0, "T5c OpenCamera");
        std::string id_c;
        C4CHECK(capture_stage1(cli, 3u, &id_c), "T5c CaptureStage1QuickView");
        img_sess->EnqueuePendingImage(id_c);
        const int rel_before_c = mock.release_idle_calls.load(std::memory_order_acquire);
        C4CHECK(static_cast<DijunCameraDeviceImpl *>(dev_c.GetRefPtr())->Close() == 0, "T5c Close (deferred)");
        dev_c = nullptr;
        C4CHECK(cli.is_connected() && mock.release_idle_calls.load(std::memory_order_acquire) == rel_before_c,
                "T5c deferred before failing Stage-2");
        mock.fail_next_submit_frame.store(true, std::memory_order_release);
        C4CHECK(img_sess->ProcessImage(id_c) != 0, "T5c Stage-2 ProcessImage returns failure on backend EIO");
        for (int i = 0; i < 40 && (cli.is_connected() || core.active_client_count() != 0u ||
                                   mock.release_idle_calls.load(std::memory_order_acquire) <= rel_before_c); ++i) {
            usleep(10000);
        }
        C4CHECK(!cli.is_connected() && core.active_client_count() == 0u &&
                !core.deferred_idle_reclaim_pending() && core.active_dps_jobs_count() == 0u &&
                mock.release_idle_calls.load(std::memory_order_acquire) == rel_before_c + 1,
                "T5c failed DPS auto-reclaimed provider lease & UDS to 0");

        /* Unknown DPS id after idle also fails cleanly and returns to 0 UDS connections */
        C4CHECK(img_sess->ProcessImage("missing_dps_id_c4") != 0, "T5c unknown DPS id rejected");
        for (int i = 0; i < 20 && (cli.is_connected() || core.active_client_count() != 0u); ++i) usleep(10000);
        C4CHECK(!cli.is_connected() && core.active_client_count() == 0u,
                "T5c unknown DPS id leaves 0 UDS connections");

        /* T5d: DPS timeout path (never calling ProcessImage) -> auto reaped to 0 on server & daemon */
        setenv("DIJUN_CAM_DPS_JOB_TIMEOUT_MS", "80", 1);
        sptr<HdiBase> dev_d;
        C4CHECK(host.OpenCamera("device/0", nullptr, dev_d) == 0, "T5d OpenCamera");
        std::string id_d;
        C4CHECK(capture_stage1(cli, 4u, &id_d), "T5d CaptureStage1QuickView");
        img_sess->EnqueuePendingImage(id_d);
        const int rel_before_d = mock.release_idle_calls.load(std::memory_order_acquire);
        const uint32_t reaps_before_d = core.dps_timeout_reaps();
        C4CHECK(static_cast<DijunCameraDeviceImpl *>(dev_d.GetRefPtr())->Close() == 0, "T5d Close (deferred)");
        dev_d = nullptr;
        C4CHECK(cli.is_connected() && mock.release_idle_calls.load(std::memory_order_acquire) == rel_before_d,
                "T5d deferred immediately after Close");
        for (int i = 0; i < 100 && (cli.is_connected() || core.active_client_count() != 0u ||
                                    mock.release_idle_calls.load(std::memory_order_acquire) <= rel_before_d); ++i) {
            usleep(15000);
        }
        C4CHECK(core.dps_timeout_reaps() >= reaps_before_d + 1u, "T5d server reaped timed-out DPS job");
        C4CHECK(mock.release_idle_calls.load(std::memory_order_acquire) == rel_before_d + 1,
                "T5d timed-out DPS auto-released provider lease");
        C4CHECK(!cli.is_connected() && !host.session_ctrl()->DeferredDisconnectPending() &&
                !core.deferred_idle_reclaim_pending() && core.active_client_count() == 0u,
                "T5d timed-out DPS auto-disconnected UDS to 0");
        unsetenv("DIJUN_CAM_DPS_JOB_TIMEOUT_MS");

        img_sess_base = nullptr;
    }

    /* T5e: Direct Os4AidlHalBackend dps_mgr_ deferred lease gate */
    {
        Os4AidlHalBackend backend;
        DijunDpsSessionManager *mgr = backend.GetDpsSessionManager();
        C4CHECK(mgr != nullptr, "T5e backend exposes owned dps_mgr_");
        if (mgr) {
            uint64_t jid = 0ULL;
            C4CHECK(mgr->SubmitStage1Job(1u, 0u, "dps_backend_t5e", -1, -1, 0ULL, 5000u, &jid) == 0,
                    "T5e SubmitStage1Job ok");
            C4CHECK(backend.ActiveDpsJobCount() == 1u, "T5e ActiveDpsJobCount == 1");
            C4CHECK(backend.ReleaseIdleLease() == -EBUSY && backend.DeferredIdleReclaimPending(),
                    "T5e Os4AidlHalBackend::ReleaseIdleLease defers with -EBUSY while dps_mgr_ active");
            struct dijun_dps_event ev{};
            ev.tx_code = 4u; /* onCaptureCompleted */
            ev.frame_number = 1u;
            snprintf(ev.image_name, sizeof(ev.image_name), "dps_backend_t5e");
            C4CHECK(mgr->HandleBgEvent(&ev, 0ULL) == 0, "T5e DPS job completed");
            C4CHECK(backend.ActiveDpsJobCount() == 0u, "T5e ActiveDpsJobCount == 0 after completion");
            C4CHECK(backend.ReleaseIdleLease() == 0 && !backend.DeferredIdleReclaimPending(),
                    "T5e Os4AidlHalBackend::ReleaseIdleLease succeeds after DPS completes");
        }
    }

    DijunTorchDynApi::Instance().Shutdown();
    __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
    pthread_join(sth, nullptr);
    (void)unlink(sock.c_str());
    (void)unlink((sock + ".lock").c_str());
    (void)unlink(st_p.c_str());
    (void)unlink(sum_p.c_str());
    (void)rmdir(cap_d.c_str());
}

/* ==================== T6 (R1 P1-1): Lazy Boot + Query/EntireClose + 8-Thread Stress ==================== */

struct T6RaceArg {
    OHOS::HDI::Camera::DijunCameraHostImpl *host;
    DijunCamClientSession *cli;
    int tid;
    std::atomic<int> *query_ok;
    std::atomic<int> *query_fail;
    std::atomic<int> *direct_rpc_ok;
    std::atomic<int> *direct_rpc_fail;
};

void *t6_race_worker_fn(void *vp)
{
    using namespace OHOS::HDI;
    using namespace OHOS::HDI::Camera;
    using OHOS::sptr;

    auto *a = static_cast<T6RaceArg *>(vp);
    for (int i = 0; i < 40; ++i) {
        if (a->tid == 0 || a->tid == 1) {
            std::vector<std::string> ids;
            if (a->host->GetCameraIds(ids) == 0 && ids.size() >= 4u) {
                a->query_ok->fetch_add(1, std::memory_order_relaxed);
            } else {
                a->query_fail->fetch_add(1, std::memory_order_relaxed);
            }
            std::vector<uint8_t> ab;
            if (a->host->GetCameraAbility((i & 1) ? "device/0" : "device/2", ab) == 0 && !ab.empty()) {
                a->query_ok->fetch_add(1, std::memory_order_relaxed);
            } else {
                a->query_fail->fetch_add(1, std::memory_order_relaxed);
            }
        } else if (a->tid == 2) {
            struct dijun_cam_enum_resp eresp{};
            if (a->cli->EnumCameras(&eresp) == 0 && eresp.count >= 1u) {
                a->direct_rpc_ok->fetch_add(1, std::memory_order_relaxed);
            } else {
                a->direct_rpc_fail->fetch_add(1, std::memory_order_relaxed);
            }
            struct dijun_cam_sensor_desc desc{};
            if (a->cli->GetCameraAbility(0u, "device/0", &desc) == 0 && desc.online == 1u) {
                a->direct_rpc_ok->fetch_add(1, std::memory_order_relaxed);
            } else {
                a->direct_rpc_fail->fetch_add(1, std::memory_order_relaxed);
            }
        } else if (a->tid == 3 || a->tid == 4) {
            sptr<HdiBase> dev;
            const char *cid = ((i + a->tid) & 1) ? "device/0" : "device/1";
            if (a->host->OpenCamera(cid, nullptr, dev) == 0 && dev.GetRefPtr() != nullptr) {
                usleep(200);
                (void)static_cast<DijunCameraDeviceImpl *>(dev.GetRefPtr())->Close();
                dev = nullptr;
            }
        } else if (a->tid == 5 || a->tid == 6) {
            sptr<HdiBase> dev;
            if (a->host->OpenCamera("device/0", nullptr, dev) == 0 && dev.GetRefPtr() != nullptr) {
                usleep(150);
                (void)a->host->EntireCloseDevice();
                dev = nullptr;
            } else {
                (void)a->host->EntireCloseDevice();
            }
        } else {
            (void)a->cli->DisconnectIfIdle();
            std::vector<std::string> ids;
            if (a->host->GetCameraIds(ids) == 0 && ids.size() >= 4u) {
                a->query_ok->fetch_add(1, std::memory_order_relaxed);
            } else {
                a->query_fail->fetch_add(1, std::memory_order_relaxed);
            }
        }
    }
    return nullptr;
}

void test_t6_lazy_boot_idle_disconnect_and_8thr_stress(const char *td, const char *bsp_root)
{
    using namespace OHOS::HDI;
    using namespace OHOS::HDI::Camera;
    using OHOS::sptr;

    if (bsp_root && bsp_root[0]) {
        const std::string daemon_src =
            std::string(bsp_root) + "/bsp/camera-daemon/src/cam/src/dijun_camera_daemon.cpp";
        const std::string dtxt = read_text_file(daemon_src);
        C4CHECK(!dtxt.empty(), "T6 daemon source readable");
        const size_t main_pos = dtxt.find("int main(int argc");
        C4CHECK(main_pos != std::string::npos &&
                dtxt.find("cam_client.Connect()", main_pos) == std::string::npos,
                "T6 main() contains ZERO eager cam_client.Connect() call");
    }

    DijunTorchDynApi::Instance().ConfigureTestHooks(
        c4_noop_torch_set, c4_noop_torch_set_level, c4_noop_torch_set_busy, c4_noop_torch_set_cb);

    const std::string sock = std::string(td) + "/c4_t6_cam.v1";
    const std::string cap_d = std::string(td) + "/c4_t6_caps";
    const std::string st_p = std::string(td) + "/c4_t6_active.state";
    const std::string sum_p = std::string(td) + "/c4_t6_summary.txt";
    (void)mkdir(cap_d.c_str(), 0755);
    setenv("DIJUN_CAMERA_ACTIVE_STATE_PATH", st_p.c_str(), 1);
    setenv("DIJUN_CAM_HOST_SUMMARY_PATH", sum_p.c_str(), 1);

    MockWaveC4Aidl mock{};
    DijunCamAidlOps ops = make_c4_aidl_ops();
    DijunCamServerCore core;
    C4CHECK(core.InitAidlBackend(&ops, &mock, cap_d.c_str(), false) == 0, "T6 server standby init");

    volatile sig_atomic_t stop = 0;
    ServerThreadCtx sctx{&core, sock, &stop};
    pthread_t sth = 0;
    C4CHECK(pthread_create(&sth, nullptr, server_thread_fn, &sctx) == 0, "T6 start server");
    for (int i = 0; i < 60 && access(sock.c_str(), F_OK) != 0; ++i) usleep(10000);

    {
        DijunCamClientSession cli;
        cli.SetSocketPath(sock.c_str());
        DijunCameraHostImpl host(&cli);

        /* Lazy boot: 0 UDS connections & 0 server clients before any RPC */
        C4CHECK(!cli.is_connected() && core.active_client_count() == 0u,
                "T6 lazy boot holds 0 UDS connections");

        /* Read-only queries auto-connect then immediately release UDS back to 0 */
        std::vector<std::string> ids;
        C4CHECK(host.GetCameraIds(ids) == 0 && ids.size() >= 4u, "T6 GetCameraIds ok");
        for (int i = 0; i < 30 && core.active_client_count() != 0u; ++i) usleep(10000);
        C4CHECK(!cli.is_connected() && core.active_client_count() == 0u,
                "T6 GetCameraIds released idle UDS back to 0");

        std::vector<uint8_t> ab;
        C4CHECK(host.GetCameraAbility("device/0", ab) == 0 && !ab.empty(), "T6 GetCameraAbility ok");
        for (int i = 0; i < 30 && core.active_client_count() != 0u; ++i) usleep(10000);
        C4CHECK(!cli.is_connected() && core.active_client_count() == 0u,
                "T6 GetCameraAbility released idle UDS back to 0");

        /* OpenCamera -> EntireCloseDevice MUST release session AND UDS back to 0 */
        sptr<HdiBase> dev;
        C4CHECK(host.OpenCamera("device/0", nullptr, dev) == 0 && cli.is_connected(),
                "T6 OpenCamera connects lazily");
        C4CHECK(host.EntireCloseDevice() == 0, "T6 EntireCloseDevice ok");
        dev = nullptr;
        for (int i = 0; i < 40 && (cli.is_connected() || core.active_client_count() != 0u); ++i) usleep(10000);
        C4CHECK(!cli.is_connected() && cli.session_id() == 0ULL && core.active_client_count() == 0u,
                "T6 EntireCloseDevice released UDS & server client count to 0");

        /* 8-thread high-frequency concurrent Query/Open/Close/EntireCloseDevice + DisconnectIfIdle stress */
        enum { NTHR = 8 };
        pthread_t th[NTHR]{};
        T6RaceArg args[NTHR]{};
        std::atomic<int> query_ok{0}, query_fail{0}, direct_ok{0}, direct_fail{0};
        for (int i = 0; i < NTHR; ++i) {
            args[i].host = &host;
            args[i].cli = &cli;
            args[i].tid = i;
            args[i].query_ok = &query_ok;
            args[i].query_fail = &query_fail;
            args[i].direct_rpc_ok = &direct_ok;
            args[i].direct_rpc_fail = &direct_fail;
            C4CHECK(pthread_create(&th[i], nullptr, t6_race_worker_fn, &args[i]) == 0,
                    "T6 spawn 8-thr stress worker");
        }
        for (int i = 0; i < NTHR; ++i) {
            pthread_join(th[i], nullptr);
        }
        C4CHECK(host.EntireCloseDevice() == 0, "T6 final EntireCloseDevice quiesce");
        for (int i = 0; i < 50 && (cli.is_connected() || core.active_client_count() != 0u); ++i) usleep(10000);
        C4CHECK(query_fail.load() == 0 && query_ok.load() >= 200,
                "T6 8-thread host GetCameraIds/GetCameraAbility 0 failures");
        C4CHECK(direct_fail.load() == 0 && direct_ok.load() == 80,
                "T6 8-thread direct EnumCameras/GetCameraAbility RPCs 0 failures under concurrent DisconnectIfIdle");
        C4CHECK(!cli.is_connected() && cli.session_id() == 0ULL && core.active_client_count() == 0u,
                "T6 post-stress quiesced to 0 UDS connections & 0 active server clients");
        C4CHECK(mock.release_idle_calls.load() >= 1, "T6 provider idle lease reclaimed after stress");
    }

    DijunTorchDynApi::Instance().Shutdown();
    __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
    pthread_join(sth, nullptr);
    (void)unlink(sock.c_str());
    (void)unlink((sock + ".lock").c_str());
    (void)unlink(st_p.c_str());
    (void)unlink(sum_p.c_str());
    (void)rmdir(cap_d.c_str());
}

/* ==================== T7: P0-6 Async Cold-Start + Route-B Mid-Warmup Preempt + Prelaunch TTL ==================== */

void test_t7_p06_async_coldstart_prelaunch_and_route_b_preempt(const char *td)
{
    using namespace OHOS;
    using namespace OHOS::HDI;
    using namespace OHOS::HDI::Camera;
    const std::string sock = std::string(td) + "/c4_t7_cam.v1";
    const std::string cap_d = std::string(td) + "/c4_t7_caps";
    const std::string st_p = std::string(td) + "/c4_t7_active.state";
    const std::string sum_p = std::string(td) + "/c4_t7_summary.txt";
    (void)mkdir(cap_d.c_str(), 0755);
    setenv("DIJUN_CAMERA_ACTIVE_STATE_PATH", st_p.c_str(), 1);
    setenv("DIJUN_CAM_HOST_SUMMARY_PATH", sum_p.c_str(), 1);
    setenv("DIJUN_CAM_PRELAUNCH_WARMUP_TTL_MS", "120", 1);

    MockWaveC4Aidl mock{};
    mock.ensure_ready_delay_ms.store(220u, std::memory_order_release);
    DijunCamAidlOps ops = make_c4_aidl_ops();
    DijunCamServerCore core;
    C4CHECK(core.InitAidlBackend(&ops, &mock, cap_d.c_str(), false) == 0, "T7 server standby init");

    volatile sig_atomic_t stop = 0;
    ServerThreadCtx sctx{&core, sock, &stop};
    pthread_t sth = 0;
    C4CHECK(pthread_create(&sth, nullptr, server_thread_fn, &sctx) == 0, "T7 start server");
    for (int i = 0; i < 60 && access(sock.c_str(), F_OK) != 0; ++i) usleep(10000);

    auto now_ms = []() -> uint64_t {
        struct timespec ts{};
        (void)clock_gettime(CLOCK_MONOTONIC, &ts);
        return static_cast<uint64_t>(ts.tv_sec) * 1000ULL + static_cast<uint64_t>(ts.tv_nsec / 1000000L);
    };

    /* T7a: Non-blocking OpenCamera("device/1") returns <50ms during 220ms cold boot;
     *      UpdateSettings returns <20ms without blocking; ConfigureStreams finishes & Close reclaims to 0_resident */
    {
        DijunCamClientSession cli;
        cli.SetSocketPath(sock.c_str());
        DijunCameraHostImpl host(&cli);

        const uint64_t t0 = now_ms();
        sptr<HdiBase> dev;
        const int orc = host.OpenCamera("device/1", nullptr, dev);
        const uint64_t open_ms = now_ms() - t0;
        C4CHECK(orc == 0 && dev.GetRefPtr() != nullptr && open_ms < 50ULL,
                "T7a OpenCamera(device/1) returns non-blocking (<50ms) during 220ms provider cold-start");

        struct dijun_cam_settings st{};
        st.fps_min = 15;
        st.fps_max = 30;
        st.zoom_ratio_x100 = 100u;
        const uint64_t u0 = now_ms();
        const int urc = cli.UpdateSettings(st);
        const uint64_t upd_ms = now_ms() - u0;
        C4CHECK(urc == 0 && upd_ms < 25ULL,
                "T7a UpdateSettings returns <25ms without blocking on in-flight async warmup");

        C4CHECK(cli.ConfigureStreams(1920u, 1440u, 4096u, 3072u, false) == 0,
                "T7a ConfigureStreams synchronizes with in-flight warmup and succeeds");
        C4CHECK(host.EntireCloseDevice() == 0, "T7a EntireCloseDevice ok");
        dev = nullptr;
        for (int i = 0; i < 40 && (cli.is_connected() || core.active_client_count() != 0u); ++i) usleep(10000);
        C4CHECK(!cli.is_connected() && core.active_client_count() == 0u &&
                core.idle_lease_reclaim_count() >= 1u && mock.release_idle_calls.load() >= 1,
                "T7a post-Close reclaimed cleanly back to A10 0_resident");
    }

    /* T7b: Route-B preemption mid-220ms-cold-warmup cancels warmup and succeeds in <120ms! */
    {
        DijunCamClientSession cli_a;
        DijunCamClientSession cli_b;
        C4CHECK(cli_a.Connect(sock.c_str()) == 0 && cli_b.Connect(sock.c_str()) == 0, "T7b connect A & B");
        struct dijun_cam_acquire_resp ra{}, rb{};
        C4CHECK(cli_a.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/1", 1u, &ra) == 0,
                "T7b Route A starts 220ms async warmup");
        usleep(20000); /* Ensure background warmup thread is mid-flight */
        const uint64_t p0 = now_ms();
        const int brc = cli_b.AcquireSession(DIJUN_CAM_ROUTE_ANCO_B, "device/0", 0u, &rb);
        const uint64_t preempt_ms = now_ms() - p0;
        C4CHECK(brc == 0 && rb.session_id != 0ULL && preempt_ms < 120ULL &&
                mock.cancel_warmup_calls.load() >= 1,
                "T7b Route-B preempted mid-cold-warmup in <120ms via cancel_warmup");
        (void)cli_b.ReleaseSession(0);
        cli_a.Disconnect();
        cli_b.Disconnect();
        for (int i = 0; i < 40 && core.active_client_count() != 0u; ++i) usleep(10000);
        C4CHECK(core.active_client_count() == 0u, "T7b 0 active clients after Route-B release");
    }

    /* T7c: Prelaunch / PrelaunchWithOpMode starts async warmup, keeps 0 UDS open, and auto-reclaims after TTL */
    {
        mock.ensure_ready_delay_ms.store(30u, std::memory_order_release);
        const int ensure_before = mock.ensure_ready_calls.load();
        const int reclaim_before = mock.release_idle_calls.load();

        DijunCamClientSession cli;
        cli.SetSocketPath(sock.c_str());
        DijunCameraHostImpl host(&cli);

        const uint64_t p0 = now_ms();
        C4CHECK(host.PrelaunchWithOpMode(nullptr, 0) == 0 && (now_ms() - p0) < 40ULL,
                "T7c PrelaunchWithOpMode returns non-blocking (<40ms)");
        for (int i = 0; i < 30 && (cli.is_connected() || core.active_client_count() != 0u); ++i) usleep(10000);
        C4CHECK(!cli.is_connected() && core.active_client_count() == 0u,
                "T7c PrelaunchWithOpMode leaves 0 lingering UDS connections");

        /* Wait for 30ms warmup + 120ms TTL + watchdog tick to auto-reclaim back to 0_resident */
        for (int i = 0; i < 50 && mock.release_idle_calls.load() <= reclaim_before; ++i) usleep(15000);
        C4CHECK(mock.ensure_ready_calls.load() > ensure_before &&
                mock.release_idle_calls.load() > reclaim_before &&
                core.active_client_count() == 0u,
                "T7c unused Prelaunch warmup auto-reclaimed cleanly to 0_resident after TTL expiry");
    }

    /* T7d (P0-1): 10x early Acquire + immediate Release mid-220ms-warmup MUST ALWAYS invoke
     * release_idle_lease & increment idle_lease_reclaim_count (zero race skip under ASan/TSan)! */
    {
        mock.ensure_ready_delay_ms.store(220u, std::memory_order_release);
        for (int iter = 0; iter < 10; ++iter) {
            const int rel_before = mock.release_idle_calls.load();
            const uint32_t cnt_before = core.idle_lease_reclaim_count();
            DijunCamClientSession cli;
            C4CHECK(cli.Connect(sock.c_str()) == 0, "T7d connect");
            struct dijun_cam_acquire_resp aresp{};
            C4CHECK(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/1", 1u, &aresp) == 0, "T7d acquire");
            C4CHECK(cli.ReleaseSession(0) == 0, "T7d immediate early release");
            cli.Disconnect();
            for (int w = 0; w < 30 && core.active_client_count() != 0u; ++w) usleep(5000);
            C4CHECK(mock.release_idle_calls.load() > rel_before &&
                    core.idle_lease_reclaim_count() > cnt_before,
                    "T7d (P0-1) early release mid-warmup deterministically triggered release_idle_lease");
        }
    }

    /* T7e (P0-3): Mixed streams 1920x1080 + 1088x1088 MUST sync HAL-configured (1920x1080)
     * into shared_committed & producer fetch dims (NEVER independent max 1920x1088 -> -EMSGSIZE)! */
    {
        mock.ensure_ready_delay_ms.store(10u, std::memory_order_release);
        mock.last_cfg_pw.store(0u, std::memory_order_release);
        mock.last_cfg_ph.store(0u, std::memory_order_release);
        mock.last_submit_w.store(0u, std::memory_order_release);
        mock.last_submit_h.store(0u, std::memory_order_release);
        const int sub_before = mock.submit_frame_calls.load();

        DijunCamClientSession cli;
        cli.SetSocketPath(sock.c_str());
        DijunCameraHostImpl host(&cli);
        sptr<HdiBase> dev_b, op_b;
        C4CHECK(host.OpenCamera("device/1", nullptr, dev_b) == 0 && dev_b.GetRefPtr() != nullptr,
                "T7e OpenCamera(device/1)");
        auto *dev = static_cast<DijunCameraDeviceImpl *>(dev_b.GetRefPtr());
        C4CHECK(dev->GetStreamOperator(nullptr, op_b) == 0 && op_b.GetRefPtr() != nullptr,
                "T7e GetStreamOperator");
        auto *op = static_cast<DijunStreamOperatorImpl *>(op_b.GetRefPtr());

        StreamInfoLite s_prev{}, s_sq{};
        s_prev.streamId_ = 1;
        s_prev.width_ = 1920;
        s_prev.height_ = 1080;
        s_prev.format_ = 24;
        s_prev.intent_ = DIJUN_STREAM_INTENT_PREVIEW;
        s_sq.streamId_ = 2;
        s_sq.width_ = 1088;
        s_sq.height_ = 1088;
        s_sq.format_ = 24;
        s_sq.intent_ = DIJUN_STREAM_INTENT_PREVIEW;
        C4CHECK(op->CreateStreams({s_prev, s_sq}) == 0, "T7e CreateStreams(1920x1080 + 1088x1088)");
        C4CHECK(op->CommitStreams(0, {}) == 0, "T7e CommitStreams mixed streams");
        C4CHECK(mock.last_cfg_pw.load() == 1920u && mock.last_cfg_ph.load() == 1080u,
                "T7e (P0-3) HAL ConfigureStreams received exact max-area 1920x1080");

        CaptureInfoLite cap{};
        cap.streamIds_ = {1, 2};
        C4CHECK(op->Capture(401, cap, true) == 0, "T7e Capture mixed 1920x1080+1088x1088");
        for (int i = 0; i < 60 && mock.submit_frame_calls.load() <= sub_before; ++i) usleep(10000);
        C4CHECK(mock.submit_frame_calls.load() > sub_before &&
                mock.last_submit_w.load() == 1920u &&
                mock.last_submit_h.load() == 1080u,
                "T7e (P0-3) ProducerLoop fetched exact HAL 1920x1080 (NEVER bogus 1920x1088 -> -EMSGSIZE)");

        C4CHECK(op->CancelCapture(401) == 0, "T7e CancelCapture");
        C4CHECK(host.EntireCloseDevice() == 0, "T7e EntireCloseDevice");
        op_b = nullptr;
        dev_b = nullptr;
        for (int i = 0; i < 40 && core.active_client_count() != 0u; ++i) usleep(10000);
    }

    /* T7f (P1-5): Same-client reentrant Acquire & StopStream mid-220ms-warmup (with real io_mu)
     * MUST cancel warmup BEFORE stop_stream() and return <60ms (never stall 220ms on io_mu)! */
    {
        mock.ensure_ready_delay_ms.store(220u, std::memory_order_release);
        DijunCamClientSession cli;
        C4CHECK(cli.Connect(sock.c_str()) == 0, "T7f connect");
        struct dijun_cam_acquire_resp r1{}, r2{};
        C4CHECK(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/1", 1u, &r1) == 0, "T7f initial Acquire");
        usleep(20000); /* Let warmup thread acquire mock.io_mu */

        const int can_before1 = mock.cancel_warmup_calls.load();
        const int stop_before1 = mock.stop_stream_calls.load();
        const uint64_t t1 = now_ms();
        C4CHECK(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &r2) == 0,
                "T7f reentrant Acquire on same client");
        const uint64_t re_ms = now_ms() - t1;
        C4CHECK(re_ms < 80ULL &&
                mock.cancel_warmup_calls.load() > can_before1 &&
                mock.stop_stream_calls.load() > stop_before1,
                "T7f (P1-5) reentrant Acquire canceled warmup before stop_stream without 220ms io_mu stall");

        usleep(20000); /* Let new warmup thread acquire mock.io_mu */
        const int can_before2 = mock.cancel_warmup_calls.load();
        const int stop_before2 = mock.stop_stream_calls.load();
        const uint64_t t2 = now_ms();
        C4CHECK(cli.StopStream(0u) == 0, "T7f StopStream mid-warmup");
        const uint64_t st_ms = now_ms() - t2;
        C4CHECK(st_ms < 80ULL &&
                mock.cancel_warmup_calls.load() > can_before2 &&
                mock.stop_stream_calls.load() > stop_before2,
                "T7f (P1-5) StopStream canceled warmup before stop_stream without 220ms io_mu stall");

        C4CHECK(cli.ReleaseSession(0) == 0, "T7f ReleaseSession");
        cli.Disconnect();
        for (int i = 0; i < 40 && core.active_client_count() != 0u; ++i) usleep(10000);
        C4CHECK(core.active_client_count() == 0u, "T7f clean exit");
    }

    DijunTorchDynApi::Instance().Shutdown();
    unsetenv("DIJUN_CAM_PRELAUNCH_WARMUP_TTL_MS");
    __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
    pthread_join(sth, nullptr);
    (void)unlink(sock.c_str());
    (void)unlink((sock + ".lock").c_str());
    (void)unlink(st_p.c_str());
    (void)unlink(sum_p.c_str());
    (void)rmdir(cap_d.c_str());
}

} /* namespace */

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
    const char *home = getenv("HOME");
    std::string def_td = (home && home[0])
                             ? (std::string(home) + "/.cache/paeonia-tmp/cam-c4/t_wc4")
                             : std::string(".build_tmp/cam-c4/t_wc4");
    const std::string td = (argc > 1 && argv[1] && argv[1][0]) ? std::string(argv[1]) : def_td;
    const std::string bsp_root = (argc > 2 && argv[2] && argv[2][0]) ? std::string(argv[2]) : std::string("");
    (void)mkdir(td.c_str(), 0755);

    const int fd0 = count_open_fds();
    C4CHECK(fd0 >= 0, "baseline open fd count");

    test_t1_legacy_purge_and_config_gate(td.c_str(), bsp_root.c_str());
    test_t2_zero_cpu_fake_algos(td.c_str());
    test_t3_zero_process_reclaim_and_stress(td.c_str());
    test_t4_xr_tuning_contract_and_hygiene(bsp_root.c_str());
    test_t5_dps_deferred_reclaim_lifecycle(td.c_str());
    test_t6_lazy_boot_idle_disconnect_and_8thr_stress(td.c_str(), bsp_root.c_str());
    test_t7_p06_async_coldstart_prelaunch_and_route_b_preempt(td.c_str());

    const int fd1 = count_open_fds();
    const int fd_delta = fd1 - fd0;
    C4CHECK(fd_delta == 0, "fd_delta == 0");

    printf("test_cam_wave_c4_legacy_purge_and_reap: pass=%d fail=%d fd_delta=%d\n",
           g_pass, g_fail, fd_delta);
    return g_fail == 0 ? 0 : 1;
}
