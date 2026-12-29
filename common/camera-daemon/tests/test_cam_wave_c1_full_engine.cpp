/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * Wave C1 (CAM-S2 Deep Engine Completion) Comprehensive 4-Pillar Regression Test
 * (`test_cam_wave_c1_full_engine.cpp`)
 *
 * Covers ALL 4 Wave C1 pillars across normal, boundary/adversarial, concurrent
 * (TSan), memory-safety (ASan+UBSan+LSan), and FD-leak (`fd_delta == 0`) paths:
 *   T1: Pillar 1 - Binary-verified 126-tag VendorTag truth dictionary loading,
 *       dynamic reconciliation, type-checked lookup, hardcoded numeric ID ban,
 *       missing-tag fail-safe skip.
 *   T2: Pillar 2A - OHOS Metadata primary control channel (`0x80C1xxxx`) roundtrip,
 *       bounds rejection, and `.130 libmetadata.z.so` schema cleanliness.
 *   T3: Pillar 2B - Least-privilege fallback UDS (`cam_ext_ctrl.v1`): normal ops,
 *       SO_PEERCRED allowlist enforcement, malformed/oversized/SCM_RIGHTS scrub,
 *       4-thread TSan concurrency stress.
 *   T4: Pillar 3A - HFR physical sensor capability matrix + AOSP ConstrainedHighSpeed
 *       4-request single-transaction batch submission (rejects UW 4K120/1080p240,
 *       Front 240fps/SLMT, and fake native 960fps).
 *   T5: Pillar 3B - Decoupled dual-thread frame dispatcher (high-speed zero-copy
 *       video thread never stalled by slow preview consumer, fd_delta == 0).
 *   T6: Pillar 3C - Stock `xmi_slmt_4x_{1080p,720p}.dlc` real `NNiM` header check,
 *       corrupt DLC rejection, AI 4x interpolation (240->960fps) via mock NPU &
 *       CPU fallback with mandatory `ai_interpolated=true` / "AI 插帧" labeling.
 *   T7: Pillar 4A - 14-bit UltraRAW rear 12MP/50MP + front -ENOTSUP + RAW16
 *       14-bit sample bounds + TIFF/EP DNG 1.4 byte-level container verification.
 *   T8: Pillar 4B - Two-stage DPS (`IPostProcService` + `IBGService` `IEventCallback`
 *       tx=1..5) session lifecycle, bounded queue -EBUSY, timeout FD reaper, TSan stress.
 *   T9: Pillar 4C - <120ms HMOS Camera.hap <-> AnCo MiuiCamera.apk arbitration
 *       alignment (`DijunArbiterHandoverCoordinator` + `Os4AidlHalBackend::YieldForRouteB`
 *       + `DijunHald8ColorSessionArbiter` + real `cam.v1` server core multi-round switch).
 *   T10: Extended Wave C1 VendorTag dynamic injection into CaptureRequest metadata.
 * ============================================================================ */

#include "cam_backend_router.h"
#include "cam_ext_ctrl_uds.h"
#include "cam_hfr_slmt_pipeline.h"
#include "cam_server_core.h"
#include "cam_ultraraw_dps.h"
#include "dijun_buffer_producer_ipc.h"
#include "hald8_color_session_arbiter.h"
#include "ohos_metadata_codec.h"
#include "os4_aidl_hal_backend.h"

#include <atomic>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <string>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#include <vector>

#ifndef DIJUN_HOST_UNITTEST
#define DIJUN_HOST_UNITTEST 1
#endif
#define main dijun_camera_daemon_main_unused
#include "dijun_camera_daemon.cpp"
#undef main

#ifndef SYS_memfd_create
#define SYS_memfd_create 319
#endif

namespace {

int g_pass = 0;
int g_fail = 0;

#define WCHECK(cond, msg)                                                      \
    do {                                                                       \
        if (cond) {                                                            \
            ++g_pass;                                                          \
        } else {                                                               \
            ++g_fail;                                                          \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));  \
        }                                                                      \
    } while (0)

int count_open_fds()
{
    DIR *dp = opendir("/proc/self/fd");
    if (!dp) return -1;
    int cnt = 0;
    struct dirent *de = nullptr;
    while ((de = readdir(dp)) != nullptr) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') ++cnt;
    }
    closedir(dp);
    return cnt;
}

uint64_t mono_us()
{
    struct timespec ts{};
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000ULL +
           static_cast<uint64_t>(ts.tv_nsec / 1000L);
}

int make_memfd(const char *name, size_t sz, uint8_t fill_byte)
{
    int fd = static_cast<int>(syscall(SYS_memfd_create, name, MFD_CLOEXEC));
    if (fd < 0) return -errno;
    if (ftruncate(fd, static_cast<off_t>(sz)) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    void *p = mmap(nullptr, sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (p != MAP_FAILED) {
        memset(p, fill_byte, sz);
        munmap(p, sz);
    }
    return fd;
}

/* ---- Dynamic Provider Tag Loader from truth conf (assigns synthetic OS4-style IDs >=0x80000000) ---- */
struct MockTagDef {
    uint32_t tag_id;
    int32_t  tag_type;
    std::string section;
    std::string name;
};

static int32_t infer_expected_type_for_tag(const std::string &full)
{
    if (full == "com.xiaomi.sensor.info.focalLength35mm" ||
        full == "xiaomi.sat.targetzoom" ||
        full == "com.xiaomi.sessionparams.initAperture" ||
        full == "com.xiaomi.dng.postRawGain" ||
        full == "com.xiaomi.camera.supportedfeatures.maxZoom") {
        return 2; /* FLOAT */
    }
    if (full == "xiaomi.app.module" ||
        full == "com.xiaomi.sessionparams.processId" ||
        full == "com.xiaomi.sessionparams.operation" ||
        full == "com.xiaomi.sessionparams.eisMode" ||
        full == "com.xiaomi.sessionparams.EnableVideoHDR" ||
        full == "xiaomi.jpeg.orientation" ||
        full == "com.xiaomi.cameraid.role.cameraId" ||
        full == "com.xiaomi.mivi2.filterId" ||
        full == "com.xiaomi.mivi2.sessionId" ||
        full == "com.xiaomi.miCam.sessionParameters.hdrVideoMode" ||
        full == "com.xiaomi.stableDiffusionSR.mode" ||
        full == "com.xiaomi.mivi2.fgFrameNumber" ||
        full == "com.xiaomi.mivi2.postError" ||
        full == "com.xiaomi.dng.compressedSize" ||
        full == "com.xiaomi.dng.activesize" ||
        full == "com.xiaomi.camera.supportedfeatures.UltraRawFeatureMask" ||
        full == "com.xiaomi.camera.supportedfeatures.CamSupportedSlowMotion" ||
        full == "com.xiaomi.camera.supportedfeatures.stableDiffusionSR" ||
        full == "vendor.rcam.customHFpsTable" ||
        full == "com.xiaomi.miCam.customHfrFps.info.customHfrFpsTable" ||
        full == "xiaomi.snapshot.shotType") {
        return 1; /* INT32 */
    }
    return 0; /* BYTE (incl. vendor.rcam.hfrTimeStamp VA 0x5b480, com.xiaomi.mivi2.postSessionSig VA 0x5f3e0) */
}

static std::vector<MockTagDef> build_mock_tags_from_conf(const std::string &conf_path)
{
    std::vector<MockTagDef> out;
    FILE *fp = fopen(conf_path.c_str(), "r");
    if (!fp) return out;
    char line[512];
    uint32_t next_id = 0x80010000u;
    while (fgets(line, sizeof(line), fp)) {
        char *p = line;
        while (*p == ' ' || *p == '\t') ++p;
        if (*p == '\0' || *p == '#' || *p == '\n' || *p == '\r') continue;
        char *eq = strchr(p, '=');
        if (!eq) continue;
        char *val = eq + 1;
        while (*val == ' ' || *val == '\t') ++val;
        char *end = val + strlen(val);
        while (end > val && (end[-1] == '\n' || end[-1] == '\r' || end[-1] == ' ' || end[-1] == '\t')) {
            --end;
        }
        *end = '\0';
        std::string full(val);
        size_t dot = full.rfind('.');
        if (dot == std::string::npos) continue;
        MockTagDef d{};
        d.tag_id = next_id++;
        d.tag_type = infer_expected_type_for_tag(full);
        d.section = full.substr(0, dot);
        d.name = full.substr(dot + 1);
        out.push_back(d);
    }
    fclose(fp);
    return out;
}

/* ---- Mock OS4 AIDL Provider ---- */
struct WaveC1MockProvider {
    static constexpr uint32_t kHProv     = 10u;
    static constexpr uint32_t kHBgSvc    = 11u;
    static constexpr uint32_t kHPostProc = 12u;
    static constexpr uint32_t kHDev0     = 20u;
    static constexpr uint32_t kHDev1     = 21u;
    static constexpr uint32_t kHDev2     = 22u;
    static constexpr uint32_t kHDev3     = 23u;
    static constexpr uint32_t kHDev4     = 24u;
    static constexpr uint32_t kHSessBase = 100u;

    Os4AidlHalBackend *backend = nullptr;
    std::vector<MockTagDef> vendor_tags;
    bool expose_postproc = true;
    bool corrupt_filter_id_type = false;

    uint32_t next_sess = kHSessBase;
    uint32_t active_sess = 0u;
    uint32_t postproc_close_calls = 0u;
    uint32_t bg_req_completed_calls = 0u;
    uint32_t bg_img_name_calls = 0u;
    std::string last_bg_img_name;
    int32_t last_proc_req_count = 0;
    std::vector<uint8_t> last_req_meta;
    uint32_t yield_close_calls = 0u;
};

static int wc1_mock_open_binder(const char *, void *) { return 0; }
static void wc1_mock_close_binder(void *ctx)
{
    auto *m = static_cast<WaveC1MockProvider *>(ctx);
    if (m) ++m->yield_close_calls;
}
static int wc1_mock_acq_rel(uint32_t, void *) { return 0; }
static int wc1_mock_pump_cb(uint32_t, void *) { return 0; }

static int wc1_mock_lease_req(
    const char *,
    const char *req_cmd,
    char *resp_buf,
    size_t resp_cap,
    uint32_t,
    void *)
{
    if (strncmp(req_cmd, "ACQUIRE", 7) == 0) {
        snprintf(resp_buf, resp_cap, "OK LEASE=77 PID=4321 STATE=READY\n");
    } else if (strncmp(req_cmd, "HEARTBEAT", 9) == 0) {
        snprintf(resp_buf, resp_cap, "OK HEARTBEAT\n");
    } else {
        snprintf(resp_buf, resp_cap, "OK RELEASED\n");
    }
    return 0;
}

static size_t build_mock_camera_chars(
    uint8_t *buf, size_t cap,
    uint8_t facing, bool logical, int32_t role_id,
    uint32_t role_tag_id, uint32_t aw, uint32_t ah, float focal)
{
    const uint8_t flash = (facing == DIJUN_ANDROID_LENS_FACING_BACK) ? 1u : 0u;
    const int32_t orient = (facing == DIJUN_ANDROID_LENS_FACING_FRONT) ? 270 : 90;
    const int32_t act[4] = {0, 0, static_cast<int32_t>(aw), static_cast<int32_t>(ah)};
    const int32_t max_jpg = 16 * 1024 * 1024;
    const uint8_t caps[2] = {0u, static_cast<uint8_t>(logical ? DIJUN_ANDROID_CAP_LOGICAL_MULTI_CAMERA : 0u)};

    uint32_t tags[8] = {
        DIJUN_ANDROID_FLASH_INFO_AVAILABLE,
        DIJUN_ANDROID_LENS_FACING,
        DIJUN_ANDROID_LENS_INFO_AVAILABLE_FOCAL_LENGTHS,
        DIJUN_ANDROID_REQUEST_AVAILABLE_CAPABILITIES,
        DIJUN_ANDROID_SENSOR_ORIENTATION,
        DIJUN_ANDROID_SENSOR_INFO_ACTIVE_ARRAY_SIZE,
        DIJUN_ANDROID_JPEG_MAX_SIZE,
    };
    uint8_t types[8] = {0u, 0u, 2u, 0u, 1u, 1u, 1u};
    uint32_t counts[8] = {1u, 1u, 1u, logical ? 2u : 1u, 1u, 4u, 1u};
    const void *datas[8] = {&flash, &facing, &focal, caps, &orient, act, &max_jpg};
    size_t n = 7u;
    if (role_tag_id != 0u) {
        tags[n] = role_tag_id;
        types[n] = 1u;
        counts[n] = 1u;
        datas[n] = &role_id;
        ++n;
    }
    for (size_t i = 1u; i < n; ++i) {
        uint32_t kt = tags[i]; uint8_t ky = types[i]; uint32_t kc = counts[i]; const void *kd = datas[i];
        size_t j = i;
        while (j > 0u && tags[j - 1u] > kt) {
            tags[j] = tags[j - 1u]; types[j] = types[j - 1u]; counts[j] = counts[j - 1u]; datas[j] = datas[j - 1u];
            --j;
        }
        tags[j] = kt; types[j] = ky; counts[j] = kc; datas[j] = kd;
    }
    return dijun_android_meta_build_simple(buf, cap, tags, types, counts, datas, n);
}

static int wc1_mock_transact(
    uint32_t handle,
    uint32_t code,
    uint32_t,
    const struct dijun_aidl_parcel_buf *req_in,
    struct dijun_aidl_parcel_buf *rep,
    void *ctx)
{
    auto *m = static_cast<WaveC1MockProvider *>(ctx);
    struct dijun_aidl_parcel_buf req = *req_in;
    req.pos = 0u;

    auto read_iface_token = [&](char *out, size_t cap) -> bool {
        int32_t sm = 0, ws = 0, hdr = 0;
        if (!dijun_aidl_parcel_read_i32(&req, &sm) ||
            !dijun_aidl_parcel_read_i32(&req, &ws) ||
            !dijun_aidl_parcel_read_i32(&req, &hdr)) return false;
        return dijun_aidl_parcel_read_string16(&req, out, cap);
    };

    if (code == DIJUN_AIDL_TX_INTERFACE) {
        if (handle == WaveC1MockProvider::kHBgSvc) {
            dijun_aidl_parcel_write_string16(rep, DIJUN_AIDL_BGSERVICE_DESCRIPTOR);
            return 0;
        }
        if (handle == WaveC1MockProvider::kHPostProc) {
            dijun_aidl_parcel_write_string16(rep, DIJUN_POSTPROC_DESCRIPTOR);
            return 0;
        }
        return -ENOENT;
    }

    char desc[128];
    desc[0] = '\0';
    (void)read_iface_token(desc, sizeof(desc));

    if (handle == 0u && code == DIJUN_AIDL_TX_ISM_CHECK_SERVICE) {
        char svc[128];
        svc[0] = '\0';
        (void)dijun_aidl_parcel_read_string16(&req, svc, sizeof(svc));
        dijun_aidl_parcel_write_i32(rep, 0);
        if (strcmp(svc, DIJUN_AIDL_PROVIDER_SVC_NAME) == 0) {
            dijun_aidl_parcel_write_strong_binder_handle(rep, WaveC1MockProvider::kHProv, DIJUN_AIDL_STABILITY_VINTF);
            return 0;
        }
        if (strcmp(svc, DIJUN_AIDL_BGSERVICE_SVC_NAME) == 0) {
            dijun_aidl_parcel_write_strong_binder_handle(rep, WaveC1MockProvider::kHBgSvc, DIJUN_AIDL_STABILITY_VINTF);
            return 0;
        }
        if (m->expose_postproc && strcmp(svc, DIJUN_POSTPROC_SVC_NAME) == 0) {
            dijun_aidl_parcel_write_strong_binder_handle(rep, WaveC1MockProvider::kHPostProc, DIJUN_AIDL_STABILITY_VINTF);
            return 0;
        }
        dijun_aidl_parcel_write_null_strong_binder(rep);
        return 0;
    }

    if (handle == WaveC1MockProvider::kHBgSvc) {
        if (code == DIJUN_AIDL_TX_BGS_SET_EVENT_CB) {
            dijun_aidl_parcel_write_i32(rep, 0);
            dijun_aidl_parcel_write_i32(rep, 4321);
            return 0;
        }
        if (code == DIJUN_BGS_TX_SET_REQ_COMPLETED) {
            ++m->bg_req_completed_calls;
            dijun_aidl_parcel_write_i32(rep, 0);
            return 0;
        }
        if (code == DIJUN_BGS_TX_SET_REQ_IMG_NAME) {
            char iname[128];
            iname[0] = '\0';
            (void)dijun_aidl_parcel_read_string16(&req, iname, sizeof(iname));
            m->last_bg_img_name = iname;
            ++m->bg_img_name_calls;
            dijun_aidl_parcel_write_i32(rep, 0);
            return 0;
        }
        return -ENOSYS;
    }

    if (handle == WaveC1MockProvider::kHPostProc) {
        if (code == DIJUN_POSTPROC_TX_CLOSE) {
            ++m->postproc_close_calls;
            dijun_aidl_parcel_write_i32(rep, 0);
            dijun_aidl_parcel_write_i32(rep, 0);
            return 0;
        }
        return -ENOSYS;
    }

    if (handle == WaveC1MockProvider::kHProv) {
        if (code == DIJUN_AIDL_TX_PROV_SET_CALLBACK) {
            dijun_aidl_parcel_write_i32(rep, 0);
            return 0;
        }
        if (code == DIJUN_AIDL_TX_PROV_GET_VENDOR_TAGS) {
            std::vector<std::string> secs;
            for (const auto &t : m->vendor_tags) {
                bool found = false;
                for (const auto &s : secs) if (s == t.section) { found = true; break; }
                if (!found) secs.push_back(t.section);
            }
            dijun_aidl_parcel_write_i32(rep, 0);
            dijun_aidl_parcel_write_i32(rep, static_cast<int32_t>(secs.size()));
            for (const auto &sec : secs) {
                dijun_aidl_parcel_write_i32(rep, 1);
                size_t ssp = 0u;
                dijun_aidl_parcel_begin_parcelable(rep, &ssp);
                dijun_aidl_parcel_write_string16(rep, sec.c_str());
                std::vector<const MockTagDef *> in_sec;
                for (const auto &t : m->vendor_tags) {
                    if (t.section == sec) in_sec.push_back(&t);
                }
                dijun_aidl_parcel_write_i32(rep, static_cast<int32_t>(in_sec.size()));
                for (const auto *tp : in_sec) {
                    dijun_aidl_parcel_write_i32(rep, 1);
                    size_t tsp = 0u;
                    dijun_aidl_parcel_begin_parcelable(rep, &tsp);
                    dijun_aidl_parcel_write_i32(rep, static_cast<int32_t>(tp->tag_id));
                    dijun_aidl_parcel_write_string16(rep, tp->name.c_str());
                    int32_t ty = tp->tag_type;
                    if (m->corrupt_filter_id_type &&
                        tp->section == "com.xiaomi.mivi2" && tp->name == "filterId") {
                        ty = 0; /* wrong BYTE instead of INT32 */
                    }
                    dijun_aidl_parcel_write_i32(rep, ty);
                    dijun_aidl_parcel_end_parcelable(rep, tsp);
                }
                dijun_aidl_parcel_end_parcelable(rep, ssp);
            }
            return 0;
        }
        if (code == DIJUN_AIDL_TX_PROV_GET_CAM_IDS) {
            dijun_aidl_parcel_write_i32(rep, 0);
            dijun_aidl_parcel_write_i32(rep, 5);
            dijun_aidl_parcel_write_string16(rep, "device@1.1/vendor_xring/4");
            dijun_aidl_parcel_write_string16(rep, "device@1.1/vendor_xring/1");
            dijun_aidl_parcel_write_string16(rep, "device@1.1/vendor_xring/2");
            dijun_aidl_parcel_write_string16(rep, "device@1.1/vendor_xring/3");
            dijun_aidl_parcel_write_string16(rep, "device@1.1/vendor_xring/0");
            return 0;
        }
        if (code == DIJUN_AIDL_TX_PROV_GET_CAM_DEV) {
            char cid[96];
            cid[0] = '\0';
            (void)dijun_aidl_parcel_read_string16(&req, cid, sizeof(cid));
            uint32_t dh = WaveC1MockProvider::kHDev0;
            if (strstr(cid, "/1")) dh = WaveC1MockProvider::kHDev1;
            else if (strstr(cid, "/2")) dh = WaveC1MockProvider::kHDev2;
            else if (strstr(cid, "/3")) dh = WaveC1MockProvider::kHDev3;
            else if (strstr(cid, "/4")) dh = WaveC1MockProvider::kHDev4;
            dijun_aidl_parcel_write_i32(rep, 0);
            dijun_aidl_parcel_write_strong_binder_handle(rep, dh, DIJUN_AIDL_STABILITY_VINTF);
            return 0;
        }
    }

    if (handle >= WaveC1MockProvider::kHDev0 && handle <= WaveC1MockProvider::kHDev4) {
        if (code == DIJUN_AIDL_TX_DEV_GET_CHARS) {
            uint32_t role_tid = 0u;
            for (const auto &t : m->vendor_tags) {
                if (t.section == "com.xiaomi.cameraid.role" && t.name == "cameraId") {
                    role_tid = t.tag_id;
                    break;
                }
            }
            uint8_t meta[1024];
            size_t mlen = 0u;
            if (handle == WaveC1MockProvider::kHDev4) {
                mlen = build_mock_camera_chars(meta, sizeof(meta), DIJUN_ANDROID_LENS_FACING_BACK, true,
                                               DIJUN_XIAOMI_ROLE_REAR_SAT, role_tid, 4096u, 3072u, 6.7f);
            } else if (handle == WaveC1MockProvider::kHDev1) {
                mlen = build_mock_camera_chars(meta, sizeof(meta), DIJUN_ANDROID_LENS_FACING_FRONT, false,
                                               DIJUN_XIAOMI_ROLE_FRONT_MAIN, role_tid, 3264u, 2448u, 3.0f);
            } else if (handle == WaveC1MockProvider::kHDev2) {
                mlen = build_mock_camera_chars(meta, sizeof(meta), DIJUN_ANDROID_LENS_FACING_BACK, false,
                                               DIJUN_XIAOMI_ROLE_REAR_ULTRA, role_tid, 4096u, 3072u, 2.2f);
            } else if (handle == WaveC1MockProvider::kHDev3) {
                mlen = build_mock_camera_chars(meta, sizeof(meta), DIJUN_ANDROID_LENS_FACING_BACK, false,
                                               DIJUN_XIAOMI_ROLE_REAR_TELE, role_tid, 4096u, 3072u, 25.0f);
            } else {
                mlen = build_mock_camera_chars(meta, sizeof(meta), DIJUN_ANDROID_LENS_FACING_BACK, false,
                                               DIJUN_XIAOMI_ROLE_REAR_WIDE, role_tid, 8192u, 6144u, 6.7f);
            }
            dijun_aidl_parcel_write_i32(rep, 0);
            dijun_aidl_parcel_write_i32(rep, 1);
            size_t sp = 0u;
            dijun_aidl_parcel_begin_parcelable(rep, &sp);
            dijun_aidl_parcel_write_byte_array(rep, meta, mlen);
            dijun_aidl_parcel_end_parcelable(rep, sp);
            return 0;
        }
        if (code == DIJUN_AIDL_TX_DEV_OPEN) {
            m->active_sess = m->next_sess++;
            dijun_aidl_parcel_write_i32(rep, 0);
            dijun_aidl_parcel_write_strong_binder_handle(rep, m->active_sess, DIJUN_AIDL_STABILITY_VINTF);
            return 0;
        }
    }

    if (handle >= WaveC1MockProvider::kHSessBase) {
        if (code == DIJUN_AIDL_TX_SESS_CLOSE || code == DIJUN_AIDL_TX_SESS_FLUSH) {
            dijun_aidl_parcel_write_i32(rep, 0);
            return 0;
        }
        if (code == DIJUN_AIDL_TX_SESS_CONFIGURE) {
            int32_t present = 0, scnt = 0;
            size_t end_pos = 0u;
            (void)dijun_aidl_parcel_read_i32(&req, &present);
            (void)dijun_aidl_parcel_begin_read_parcelable(&req, &end_pos);
            (void)dijun_aidl_parcel_read_i32(&req, &scnt);
            std::vector<int32_t> sids;
            std::vector<int32_t> fmts;
            for (int32_t i = 0; i < scnt; ++i) {
                int32_t spres = 0, sid = 0, stype = 0, sw = 0, sh = 0, sfmt = 0;
                size_t send = 0u;
                (void)dijun_aidl_parcel_read_i32(&req, &spres);
                (void)dijun_aidl_parcel_begin_read_parcelable(&req, &send);
                (void)dijun_aidl_parcel_read_i32(&req, &sid);
                (void)dijun_aidl_parcel_read_i32(&req, &stype);
                (void)dijun_aidl_parcel_read_i32(&req, &sw);
                (void)dijun_aidl_parcel_read_i32(&req, &sh);
                (void)dijun_aidl_parcel_read_i32(&req, &sfmt);
                (void)dijun_aidl_parcel_end_read_parcelable(&req, send);
                sids.push_back(sid);
                fmts.push_back(sfmt);
            }
            dijun_aidl_parcel_write_i32(rep, 0);
            dijun_aidl_parcel_write_i32(rep, static_cast<int32_t>(sids.size()));
            for (size_t i = 0u; i < sids.size(); ++i) {
                dijun_aidl_parcel_write_i32(rep, 1);
                size_t sp = 0u;
                dijun_aidl_parcel_begin_parcelable(rep, &sp);
                dijun_aidl_parcel_write_i32(rep, sids[i]);
                dijun_aidl_parcel_write_i32(rep, fmts[i]);
                dijun_aidl_parcel_write_i64(rep, 0x00020103LL);
                dijun_aidl_parcel_write_i64(rep, 0LL);
                dijun_aidl_parcel_write_i32(rep, 4);
                dijun_aidl_parcel_write_i32(rep, DIJUN_HAL_DATASPACE_BT709);
                dijun_aidl_parcel_write_string16(rep, "");
                dijun_aidl_parcel_write_bool(rep, false);
                dijun_aidl_parcel_end_parcelable(rep, sp);
            }
            return 0;
        }
        if (code == DIJUN_AIDL_TX_SESS_PROC_REQ) {
            int32_t rcnt = 0;
            (void)dijun_aidl_parcel_read_i32(&req, &rcnt);
            m->last_proc_req_count = rcnt;
            int32_t first_fn = 1;
            int32_t first_sid = 1;
            int64_t first_bid = 1;
            if (rcnt >= 1) {
                int32_t rpres = 0;
                size_t rend = 0u;
                (void)dijun_aidl_parcel_read_i32(&req, &rpres);
                (void)dijun_aidl_parcel_begin_read_parcelable(&req, &rend);
                (void)dijun_aidl_parcel_read_i32(&req, &first_fn);
                int64_t fmq_sz = 0;
                (void)dijun_aidl_parcel_read_i64(&req, &fmq_sz);
                int32_t mpres = 0;
                (void)dijun_aidl_parcel_read_i32(&req, &mpres);
                if (mpres != 0) {
                    size_t mend = 0u;
                    (void)dijun_aidl_parcel_begin_read_parcelable(&req, &mend);
                    uint8_t mbuf[2048];
                    size_t mlen = 0u;
                    if (dijun_aidl_parcel_read_byte_array(&req, mbuf, sizeof(mbuf), &mlen) && mlen > 0u) {
                        m->last_req_meta.assign(mbuf, mbuf + mlen);
                    }
                    (void)dijun_aidl_parcel_end_read_parcelable(&req, mend);
                }
                int32_t inpres = 0;
                size_t inend = 0u;
                (void)dijun_aidl_parcel_read_i32(&req, &inpres);
                if (inpres != 0 && dijun_aidl_parcel_begin_read_parcelable(&req, &inend)) {
                    (void)dijun_aidl_parcel_end_read_parcelable(&req, inend);
                }
                int32_t iw = 0, ih = 0, ocnt = 0, opres = 0;
                (void)dijun_aidl_parcel_read_i32(&req, &iw);
                (void)dijun_aidl_parcel_read_i32(&req, &ih);
                (void)dijun_aidl_parcel_read_i32(&req, &ocnt);
                if (ocnt >= 1 && dijun_aidl_parcel_read_i32(&req, &opres) && opres != 0) {
                    size_t oend = 0u;
                    if (dijun_aidl_parcel_begin_read_parcelable(&req, &oend)) {
                        (void)dijun_aidl_parcel_read_i32(&req, &first_sid);
                        (void)dijun_aidl_parcel_read_i64(&req, &first_bid);
                        (void)dijun_aidl_parcel_end_read_parcelable(&req, oend);
                    }
                }
            }
            if (rcnt >= 1 && rcnt <= 4 && m->backend) {
                for (int32_t ri = 0; ri < rcnt; ++ri) {
                    uint8_t cb_buf[4096];
                    struct dijun_aidl_parcel_buf cb{};
                    dijun_aidl_parcel_init(&cb, cb_buf, sizeof(cb_buf));
                    dijun_aidl_parcel_write_interface_token(&cb, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
                    dijun_aidl_parcel_write_i32(&cb, 1);
                    dijun_aidl_parcel_write_i32(&cb, 1);
                    size_t csp = 0u;
                    dijun_aidl_parcel_begin_parcelable(&cb, &csp);
                    dijun_aidl_parcel_write_i32(&cb, first_fn + ri);
                    dijun_aidl_parcel_write_i64(&cb, 0LL);
                    dijun_aidl_parcel_write_i32(&cb, 1);
                    size_t msp = 0u;
                    dijun_aidl_parcel_begin_parcelable(&cb, &msp);
                    dijun_aidl_parcel_write_byte_array(&cb, nullptr, 0u);
                    dijun_aidl_parcel_end_parcelable(&cb, msp);
                    dijun_aidl_parcel_write_i32(&cb, 1);
                    dijun_aidl_parcel_write_i32(&cb, 1);
                    size_t bsp = 0u;
                    dijun_aidl_parcel_begin_parcelable(&cb, &bsp);
                    dijun_aidl_parcel_write_i32(&cb, first_sid);
                    dijun_aidl_parcel_write_i64(&cb, first_bid + ri);
                    dijun_aidl_parcel_write_i32(&cb, 0); /* null NativeHandle */
                    dijun_aidl_parcel_write_i32(&cb, 0); /* status = OK */
                    dijun_aidl_parcel_write_i32(&cb, 0); /* null acquireFence */
                    dijun_aidl_parcel_write_i32(&cb, 0); /* null releaseFence */
                    dijun_aidl_parcel_end_parcelable(&cb, bsp);
                    dijun_aidl_parcel_write_i32(&cb, 0); /* null inputBuffer */
                    dijun_aidl_parcel_write_i32(&cb, 1); /* partialResult = 1 */
                    dijun_aidl_parcel_write_i32(&cb, 0); /* physicalCameraMetadata = 0 */
                    dijun_aidl_parcel_end_parcelable(&cb, csp);
                    (void)m->backend->HandleCallbackTransactionForTarget(
                        DIJUN_AIDL_LOCAL_DEV_CB_PTR, DIJUN_AIDL_TX_CB_CAPTURE_RESULT, &cb, nullptr);
                }
            }
            dijun_aidl_parcel_write_i32(rep, 0);
            dijun_aidl_parcel_write_i32(rep, rcnt);
            return 0;
        }
    }
    return -ENOSYS;
}

static void init_wc1_backend(
    Os4AidlHalBackend &b,
    WaveC1MockProvider &mock,
    const std::string &truth_conf)
{
    mock.backend = &b;
    struct dijun_aidl_binder_ops bops{
        &wc1_mock_open_binder, &wc1_mock_close_binder, &wc1_mock_transact,
        &wc1_mock_acq_rel, &wc1_mock_acq_rel, &wc1_mock_pump_cb, nullptr
    };
    struct dijun_aidl_lease_ops lops{&wc1_mock_lease_req};
    b.SetTransportOps(&bops, &mock);
    b.SetLeaseOps(&lops, &mock);
    struct dijun_aidl_backend_cfg cfg{};
    Os4AidlHalBackend::InitDefaultConfig(&cfg);
    snprintf(cfg.truth_dict_path, sizeof(cfg.truth_dict_path), "%s", truth_conf.c_str());
    snprintf(cfg.truth_dict_override_path, sizeof(cfg.truth_dict_override_path), "%s.none", truth_conf.c_str());
    cfg.preview_pipeline_depth = 1u;
    WCHECK(b.Init(&cfg) == 0, "WaveC1 Os4AidlHalBackend::Init succeeded");
}

/* ---- UDS Concurrency Worker (TSan) ---- */
struct ExtCtrlWorkerArg {
    std::string sock_path;
    uint32_t worker_id;
    std::atomic<int> *errors;
};

static void *ext_ctrl_worker_fn(void *arg)
{
    auto *a = static_cast<ExtCtrlWorkerArg *>(arg);
    struct dijun_cam_ext_server_cfg wcfg{};
    dijun_cam_ext_server_cfg_init(&wcfg);
    wcfg.allow_self_cred = true;
    DijunCamExtCtrlClient cli;
    if (cli.Connect(a->sock_path.c_str(), &wcfg) != 0) {
        a->errors->fetch_add(1);
        return nullptr;
    }
    for (uint32_t i = 0u; i < 12u; ++i) {
        uint32_t v = (a->worker_id + i) % 4u;
        struct dijun_cam_ext_state st{};
        if (cli.SetParam(DIJUN_CAM_EXT_OP_SET_HALD8_COLOR_STYLE, v, &st) != 0 ||
            st.hald8_color_style > 3u) {
            a->errors->fetch_add(1);
        }
        if (cli.GetState(&st) != 0) {
            a->errors->fetch_add(1);
        }
    }
    cli.Disconnect();
    return nullptr;
}

/* ---- Dual-thread HFR Dispatcher Test Context ---- */
struct HfrTestSink {
    std::atomic<uint32_t> video_frames{0u};
    std::atomic<uint32_t> preview_frames{0u};
    std::atomic<uint32_t> last_video_fn{0u};
    std::atomic<uint32_t> last_preview_fn{0u};
    uint32_t preview_sleep_us = 15000u;
};

static void hfr_video_sink_cb(const struct dijun_dual_frame_packet *pkt, void *ctx)
{
    auto *s = static_cast<HfrTestSink *>(ctx);
    s->video_frames.fetch_add(1u);
    s->last_video_fn.store(pkt->frame_number);
}

static void hfr_preview_sink_cb(const struct dijun_dual_frame_packet *pkt, void *ctx)
{
    auto *s = static_cast<HfrTestSink *>(ctx);
    if (s->preview_sleep_us > 0u) {
        usleep(s->preview_sleep_us);
    }
    s->preview_frames.fetch_add(1u);
    s->last_preview_fn.store(pkt->frame_number);
}

/* ---- Mock NPU SLMT Predictor + Output Collector ---- */
static int mock_slmt_infer_mid(
    const uint8_t *prev_nv12,
    const uint8_t *curr_nv12,
    uint32_t,
    uint32_t,
    uint32_t,
    float alpha,
    uint8_t *out_nv12,
    size_t out_bytes,
    void *)
{
    if (!prev_nv12 || !curr_nv12 || !out_nv12) return -EINVAL;
    for (size_t i = 0u; i < out_bytes; ++i) {
        float v = static_cast<float>(prev_nv12[i]) * (1.0f - alpha) +
                  static_cast<float>(curr_nv12[i]) * alpha + 0.5f;
        out_nv12[i] = static_cast<uint8_t>(v);
    }
    return 0;
}

struct SlmtCollectedFrame {
    struct dijun_slmt_frame_meta meta;
    uint8_t first_y;
};

static void slmt_collect_cb(
    const uint8_t *nv12,
    size_t bytes,
    const struct dijun_slmt_frame_meta *meta,
    void *ctx)
{
    auto *vec = static_cast<std::vector<SlmtCollectedFrame> *>(ctx);
    SlmtCollectedFrame cf{};
    cf.meta = *meta;
    cf.first_y = (nv12 && bytes > 0u) ? nv12[0] : 0u;
    vec->push_back(cf);
}

/* ---- DPS Completion Observer & Concurrency Worker ---- */
struct DpsCbRecord {
    std::atomic<uint32_t> completed{0u};
    std::atomic<uint32_t> failed{0u};
    std::atomic<uint32_t> timed_out{0u};
    std::atomic<uint32_t> canceled{0u};
};

static void dps_cb_observer(const struct dijun_dps_job_snapshot *snap, void *ctx)
{
    auto *r = static_cast<DpsCbRecord *>(ctx);
    if (snap->state == DIJUN_DPS_JOB_COMPLETED) r->completed.fetch_add(1u);
    else if (snap->state == DIJUN_DPS_JOB_FAILED) r->failed.fetch_add(1u);
    else if (snap->state == DIJUN_DPS_JOB_TIMED_OUT) r->timed_out.fetch_add(1u);
    else if (snap->state == DIJUN_DPS_JOB_CANCELED) r->canceled.fetch_add(1u);
}

struct DpsThreadArg {
    DijunDpsSessionManager *mgr;
    uint32_t tid;
    std::atomic<int> *errors;
};

static void *dps_concurrent_worker(void *arg)
{
    auto *a = static_cast<DpsThreadArg *>(arg);
    for (uint32_t i = 0u; i < 20u; ++i) {
        char name[64];
        snprintf(name, sizeof(name), "DPS_T%u_F%u.jpg", a->tid, i);
        uint64_t jid = 0ULL;
        int rc = a->mgr->SubmitStage1Job(1000u * a->tid + i + 1u, 0u, name, -1, -1, 1000ULL + i, 5000u, &jid);
        if (rc == 0) {
            (void)a->mgr->MarkStage1QuickviewDelivered(jid, 1005ULL + i);
            struct dijun_dps_event ev{};
            ev.tx_code = (i % 5u == 0u) ? DIJUN_AIDL_TX_BG_CB_CAPTURE_FAIL : DIJUN_AIDL_TX_BG_CB_CAPTURE_DONE;
            ev.frame_number = 1000u * a->tid + i + 1u;
            snprintf(ev.image_name, sizeof(ev.image_name), "%s", name);
            ev.availability = 65536;
            (void)a->mgr->HandleBgEvent(&ev, 1020ULL + i);
        } else if (rc != -EBUSY) {
            a->errors->fetch_add(1);
        }
    }
    return nullptr;
}

static int handover_yield_adapter(uint32_t budget_ms, uint64_t *out_elapsed_us, void *ctx)
{
    auto *b = static_cast<Os4AidlHalBackend *>(ctx);
    return b->YieldForRouteB(budget_ms, out_elapsed_us);
}

} // namespace

int main(int argc, char **argv)
{
    const std::string scratch = (argc >= 2 && argv[1] && argv[1][0]) ? std::string(argv[1]) : std::string("/tmp");
    const std::string bsp_root = (argc >= 3 && argv[2] && argv[2][0]) ? std::string(argv[2]) : std::string(".");
    const std::string truth_conf = bsp_root + "/bsp/camera-daemon/configs/camera_vendor_tags_truth.conf";

    const int fd_start = count_open_fds();

    /* === T1: Pillar 1 - 126-tag Binary-Verified VendorTag Truth Dictionary & Strict Typing === */
    {
        WaveC1MockProvider mock;
        mock.vendor_tags = build_mock_tags_from_conf(truth_conf);
        WCHECK(mock.vendor_tags.size() == 126u, "T1 truth conf parsed exactly 126 binary-verified VendorTags");

        Os4AidlHalBackend b;
        init_wc1_backend(b, mock, truth_conf);

        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        WCHECK(d.truth_dict_loaded_count == 126u, "T1 backend loaded all 126 VendorTag truth entries");
        WCHECK(d.truth_dict_matched_count == 126u && d.truth_dict_unmatched_count == 0u,
               "T1 backend dynamically reconciled 126/126 VendorTags with 0 unmatched");

        uint32_t tid = 0u;
        WCHECK(b.LookupVerifiedVendorTagTyped("hald8_color_stylization_type", 0, &tid) && tid >= 0x80000000u,
               "T1 Hald8Color hald8_color_stylization_type (BYTE) dynamically matched");
        WCHECK(b.LookupVerifiedVendorTagTyped("mivi2_filter_id", 1, &tid) && tid >= 0x80000000u,
               "T1 Hald8Color mivi2_filter_id (INT32) dynamically matched");
        WCHECK(b.LookupVerifiedVendorTagTyped("master_lens_focal_35mm", 2, &tid) && tid >= 0x80000000u,
               "T1 MasterLens master_lens_focal_35mm (FLOAT) dynamically matched");
        WCHECK(b.LookupVerifiedVendorTagTyped("session_enable_video_hdr", 1, &tid) && tid >= 0x80000000u,
               "T1 SpatialDap Vision session_enable_video_hdr (INT32, VA 0x606a0) dynamically matched");
        WCHECK(b.LookupVerifiedVendorTagTyped("hfr_timestamp", 0, &tid) && tid >= 0x80000000u,
               "T1 HFR hfr_timestamp (BYTE, VA 0x5b480) dynamically matched");
        WCHECK(b.LookupVerifiedVendorTagTyped("ultraraw_supported", 0, &tid) && tid >= 0x80000000u,
               "T1 UltraRAW ultraraw_supported (BYTE) dynamically matched");
        WCHECK(b.LookupVerifiedVendorTagTyped("raw14_unpacked_enabled", 0, &tid) && tid >= 0x80000000u,
               "T1 UltraRAW raw14_unpacked_enabled (BYTE) dynamically matched");
        WCHECK(b.LookupVerifiedVendorTagTyped("sdsr_mode", 1, &tid) && tid >= 0x80000000u,
               "T1 120x SDSR sdsr_mode (INT32) dynamically matched");
        WCHECK(b.LookupVerifiedVendorTagTyped("dps_parallel_snapshot", 0, &tid) && tid >= 0x80000000u,
               "T1 Two-stage DPS dps_parallel_snapshot (BYTE) dynamically matched");

        WCHECK(!b.LookupVerifiedVendorTagTyped("mivi2_filter_id", 0 /* wrong BYTE */, &tid) && tid == 0u,
               "T1 strict type check rejects mismatched BYTE for INT32 mivi2_filter_id");
        WCHECK(!b.LookupVerifiedVendorTagTyped("nonexistent_wave_c1_key", 0, &tid),
               "T1 missing key fail-safe returns false");

        /* Adversarial hardcoded numeric ID ban in truth dictionary */
        const std::string bad_conf = scratch + "/bad_numeric_vtag.conf";
        FILE *bf = fopen(bad_conf.c_str(), "w");
        if (bf) {
            fprintf(bf, "bad_hex = 0x805a0007\n");
            fclose(bf);
        }
        WCHECK(b.LoadVendorTagTruthDictionary(bad_conf.c_str(), nullptr) == -EINVAL,
               "T1 parser strictly rejects hardcoded numeric VendorTag ID (0x805a0007)");
        (void)unlink(bad_conf.c_str());

        b.Shutdown();
    }

    /* === T2: Pillar 2A - OHOS Metadata Primary Channel (0x80C1xxxx) + .130 Schema Cleanliness === */
    {
        using OHOS::Camera::OhosMetadataCodec;
        struct dijun_cam_settings in_s{};
        in_s.hald8_color_color_style = 3u; /* Hald8Color Mono HC */
        in_s.hald8_color_style_set = 1u;
        in_s.master_lens_mm = 75u;
        in_s.spatial_dap_vision_mode = 2u; /* PQ P8.1 */
        in_s.hfr_slmt_mode = 3u;     /* 240fps + AI 4x SLMT (960fps) */
        in_s.ultraraw_mode = 2u;     /* 14-bit 50MP UltraRAW */
        in_s.sdsr_mode = 1u;         /* Enable 120x SDSR */
        in_s.dps_stage_mode = 1u;    /* Two-stage DPS */
        in_s.watermark_mode = 1u;
        in_s.wave_c1_ext_flags = 0xFFu;

        std::vector<uint8_t> blob;
        WCHECK(OhosMetadataCodec::EncodeWaveC1ExtControl(in_s, blob) && !blob.empty(),
               "T2 EncodeWaveC1ExtControl produced valid OHOS metadata blob");

        struct dijun_cam_settings dec{};
        WCHECK(OhosMetadataCodec::DecodeControlSettings(blob, dec),
               "T2 DecodeControlSettings decoded all Wave C1 extended tags");
        WCHECK(dec.hald8_color_color_style == 3u && dec.master_lens_mm == 75u &&
                   dec.spatial_dap_vision_mode == 2u && dec.hfr_slmt_mode == 3u &&
                   dec.ultraraw_mode == 2u && dec.sdsr_mode == 1u &&
                   dec.dps_stage_mode == 1u && dec.watermark_mode == 1u &&
                   (dec.wave_c1_ext_flags & DIJUN_C1_EXT_FLAG_HFR_SLMT) != 0u,
               "T2 OHOS primary channel roundtrip preserved all 8 Wave C1 controls");

        /* Invalid focal length (42mm) must be rejected/ignored */
        in_s.master_lens_mm = 42u;
        std::vector<uint8_t> bad_blob;
        (void)OhosMetadataCodec::EncodeWaveC1ExtControl(in_s, bad_blob);
        struct dijun_cam_settings dec2{};
        (void)OhosMetadataCodec::DecodeControlSettings(bad_blob, dec2);
        WCHECK(dec2.master_lens_mm == 0u, "T2 invalid master_lens_mm=42 rejected/sanitized to 0");

        /* Status blob preserves AI interpolation honest flags */
        struct dijun_cam_frame_meta fmeta{};
        fmeta.ai_interpolated = 1u;
        fmeta.hfr_batch_size = 4u;
        fmeta.slmt_interp_factor = 4u;
        fmeta.native_sensor_fps = 240u;
        fmeta.effective_output_fps = 960u;
        fmeta.active_master_lens_mm = 50u;
        fmeta.active_spatial_dap_vision = 1u;
        fmeta.active_ultraraw = 1u;
        std::vector<uint8_t> st_blob;
        OhosMetadataCodec::BuildWaveC1ExtStatus(fmeta, st_blob);
        std::vector<OHOS::Camera::MetaEntry> st_entries;
        WCHECK(!st_blob.empty() && OhosMetadataCodec::DecodeEntries(st_blob, st_entries) &&
                   OhosMetadataCodec::FindEntry(st_entries, OHOS::Camera::OHOS_DIJUN_EXT_AI_INTERP_STATUS) != nullptr &&
                   OhosMetadataCodec::FindEntry(st_entries, OHOS::Camera::OHOS_DIJUN_EXT_NATIVE_SENSOR_FPS) != nullptr &&
                   OhosMetadataCodec::FindEntry(st_entries, OHOS::Camera::OHOS_DIJUN_EXT_EFFECTIVE_OUTPUT_FPS) != nullptr,
               "T2 BuildWaveC1ExtStatus emitted honest AI-interpolation status metadata");

        /* Stock BuildCaptureResult must remain strictly free of private 0x80C1xxxx tags */
        std::vector<uint8_t> cap_blob;
        OhosMetadataCodec::BuildCaptureResult(fmeta, cap_blob);
        std::vector<OHOS::Camera::MetaEntry> cap_entries;
        WCHECK(!cap_blob.empty() && OhosMetadataCodec::DecodeEntries(cap_blob, cap_entries) &&
                   OhosMetadataCodec::FindEntry(cap_entries, OHOS::Camera::OHOS_DIJUN_EXT_AI_INTERP_STATUS) == nullptr &&
                   OhosMetadataCodec::FindEntry(cap_entries, OHOS::Camera::OHOS_DIJUN_EXT_HALD8_COLOR_STYLE) == nullptr,
               "T2 stock BuildCaptureResult emits zero private 0x80C1xxxx tags (.130 schema safe)");
    }

    /* === T3: Pillar 2B - Least-Privilege Fallback UDS (`cam_ext_ctrl.v1`) Security & Concurrency === */
    {
        const std::string sock_path = scratch + "/cam_ext_ctrl_t3.sock";
        struct dijun_cam_ext_server_cfg scfg{};
        dijun_cam_ext_server_cfg_init(&scfg);
        /* P0-2: Verify UID/GID 1013 (OHOS camera_service) is included in default allowlist */
        bool has_uid_1013 = false, has_gid_1013 = false;
        for (size_t i = 0u; i < scfg.allowed_uid_count; ++i) {
            if (scfg.allowed_uids[i] == 1013u) has_uid_1013 = true;
        }
        for (size_t i = 0u; i < scfg.allowed_gid_count; ++i) {
            if (scfg.allowed_gids[i] == 1013u) has_gid_1013 = true;
        }
        WCHECK(has_uid_1013 && has_gid_1013,
               "T3 default SO_PEERCRED allowlist includes UID/GID 1013 (OHOS camera_service)");

        scfg.socket_path = sock_path.c_str();
        scfg.allow_self_cred = true;
        scfg.max_clients = 8u;
        scfg.client_idle_timeout_ms = 5000u;

        DijunCamExtCtrlServer srv;
        WCHECK(srv.Start(&scfg) == 0, "T3 cam_ext_ctrl.v1 UDS server started (no global umask race)");

        /* P1-1: Pass explicit cred_cfg with allow_self_cred=true (zero host UID=1000 dependency!) */
        DijunCamExtCtrlClient cli;
        WCHECK(cli.Connect(sock_path.c_str(), &scfg) == 0, "T3 authorized client connected via injected cred_cfg");
        WCHECK(cli.Ping() == 0, "T3 PING ok");

        struct dijun_cam_ext_state st{};
        dijun_cam_ext_state_init_default(&st);
        st.hald8_color_style = 1u;
        st.master_lens_mm = 50u;
        st.spatial_dap_vision_mode = 1u;
        st.hfr_slmt_mode = 3u;
        st.ultraraw_mode = 1u;
        st.sdsr_mode = 1u;
        st.dps_stage_mode = 1u;
        st.watermark_mode = 1u;
        st.ai_interpolated_flag = 1u;
        st.ext_mask = 0xFFu;
        st.native_fps_hint = 240u;
        st.output_fps_hint = 960u;
        struct dijun_cam_ext_state applied{};
        WCHECK(cli.ApplyBatch(&st, &applied) == 0 &&
                   applied.hald8_color_style == 1u && applied.master_lens_mm == 50u &&
                   applied.hfr_slmt_mode == 3u && applied.ai_interpolated_flag == 1u &&
                   applied.native_fps_hint == 240u && applied.output_fps_hint == 960u,
               "T3 APPLY_BATCH applied cleanly and enforced AI interpolation invariants");

        /* Boundary invalid parameter rejections */
        WCHECK(cli.SetParam(DIJUN_CAM_EXT_OP_SET_MASTER_LENS, 42u, nullptr) == -EINVAL,
               "T3 invalid master_lens_mm=42 rejected over UDS");
        WCHECK(cli.SetParam(DIJUN_CAM_EXT_OP_SET_HALD8_COLOR_STYLE, 99u, nullptr) == -EINVAL,
               "T3 invalid hald8_color_style=99 rejected over UDS");

        /* Raw adversarial frames: bad magic & SCM_RIGHTS FD smuggling */
        {
            int raw_fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
            struct sockaddr_un sun{};
            sun.sun_family = AF_UNIX;
            snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", sock_path.c_str());
            WCHECK(raw_fd >= 0 && connect(raw_fd, reinterpret_cast<struct sockaddr *>(&sun), sizeof(sun)) == 0,
                   "T3 raw probe connected");

            struct dijun_cam_ext_hdr bad_h{};
            bad_h.magic = 0xDEADBEEFu;
            bad_h.version = DIJUN_CAM_EXT_VERSION;
            bad_h.opcode = DIJUN_CAM_EXT_OP_PING;
            bad_h.flags = DIJUN_CAM_EXT_FLAG_REQ;
            (void)send(raw_fd, &bad_h, sizeof(bad_h), MSG_NOSIGNAL);
            struct dijun_cam_ext_hdr r_h{};
            ssize_t rn = recv(raw_fd, &r_h, sizeof(r_h), 0);
            WCHECK(rn == static_cast<ssize_t>(sizeof(r_h)) && r_h.status < 0,
                   "T3 bad magic frame rejected");

            int smuggle_fd = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
            struct dijun_cam_ext_hdr good_h{};
            good_h.magic = DIJUN_CAM_EXT_MAGIC;
            good_h.version = DIJUN_CAM_EXT_VERSION;
            good_h.opcode = DIJUN_CAM_EXT_OP_PING;
            good_h.flags = DIJUN_CAM_EXT_FLAG_REQ;
            good_h.seq_id = 77u;
            struct iovec iov{&good_h, sizeof(good_h)};
            union {
                char buf[CMSG_SPACE(sizeof(int))];
                struct cmsghdr align;
            } cbuf{};
            struct msghdr msg{};
            msg.msg_iov = &iov;
            msg.msg_iovlen = 1u;
            msg.msg_control = cbuf.buf;
            msg.msg_controllen = sizeof(cbuf.buf);
            struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
            cm->cmsg_level = SOL_SOCKET;
            cm->cmsg_type = SCM_RIGHTS;
            cm->cmsg_len = CMSG_LEN(sizeof(int));
            memcpy(CMSG_DATA(cm), &smuggle_fd, sizeof(int));
            (void)sendmsg(raw_fd, &msg, MSG_NOSIGNAL);
            close(smuggle_fd);
            rn = recv(raw_fd, &r_h, sizeof(r_h), 0);
            WCHECK(rn >= 0, "T3 SCM_RIGHTS frame handled cleanly without server crash");
            close(raw_fd);
        }

        /* 4-thread TSan concurrency stress */
        std::atomic<int> conc_err{0};
        pthread_t th[4];
        ExtCtrlWorkerArg warg[4];
        for (uint32_t i = 0u; i < 4u; ++i) {
            warg[i].sock_path = sock_path;
            warg[i].worker_id = i;
            warg[i].errors = &conc_err;
            pthread_create(&th[i], nullptr, ext_ctrl_worker_fn, &warg[i]);
        }
        for (uint32_t i = 0u; i < 4u; ++i) pthread_join(th[i], nullptr);
        WCHECK(conc_err.load() == 0, "T3 4-thread concurrent UDS clients passed TSan with 0 errors");
        cli.Disconnect();

        struct dijun_cam_ext_server_stats sstats{};
        srv.GetStats(&sstats);
        WCHECK(sstats.malformed_frame_rejects >= 1u && sstats.invalid_param_rejects >= 2u &&
                   sstats.unexpected_fds_closed >= 1u && sstats.requests_ok >= 50u,
               "T3 UDS stats recorded malformed/invalid/SCM_RIGHTS_closed and concurrent ok requests");
        srv.Stop();

        /* SO_PEERCRED unauthorized UID deny test */
        struct dijun_cam_ext_server_cfg deny_cfg{};
        dijun_cam_ext_server_cfg_init(&deny_cfg);
        deny_cfg.socket_path = sock_path.c_str();
        deny_cfg.allow_self_cred = false;
        deny_cfg.allowed_uid_count = 1u;
        deny_cfg.allowed_uids[0] = geteuid() + 10000u;
        deny_cfg.allowed_gid_count = 1u;
        deny_cfg.allowed_gids[0] = getegid() + 10000u;
        DijunCamExtCtrlServer deny_srv;
        WCHECK(deny_srv.Start(&deny_cfg) == 0, "T3 peercred-deny server started");
        DijunCamExtCtrlClient unauth_cli;
        struct dijun_cam_ext_server_cfg cli_self_cfg{};
        dijun_cam_ext_server_cfg_init(&cli_self_cfg);
        cli_self_cfg.allow_self_cred = true;
        int urc = unauth_cli.Connect(sock_path.c_str(), &cli_self_cfg);
        int prc = (urc == 0) ? unauth_cli.Ping(200u) : urc;
        WCHECK(prc != 0, "T3 unauthorized UID rejected by SO_PEERCRED guard");
        unauth_cli.Disconnect();
        struct dijun_cam_ext_server_stats dstats{};
        deny_srv.GetStats(&dstats);
        WCHECK(dstats.peercred_rejects >= 1u, "T3 peercred_rejects incremented on unauthorized UID");
        deny_srv.Stop();
        (void)unlink(sock_path.c_str());

        /* P1-1: 8-slot slow-client DoS idle-timeout eviction verification */
        {
            const std::string dos_sock = scratch + "/cam_ext_ctrl_t3_dos.sock";
            struct dijun_cam_ext_server_cfg dcfg{};
            dijun_cam_ext_server_cfg_init(&dcfg);
            dcfg.socket_path = dos_sock.c_str();
            dcfg.allow_self_cred = true;
            dcfg.max_clients = 8u;
            dcfg.client_idle_timeout_ms = 80u;

            DijunCamExtCtrlServer dsrv;
            WCHECK(dsrv.Start(&dcfg) == 0, "T3-DoS server started with 80ms idle eviction");
            DijunCamExtCtrlClient idle_clis[8];
            for (int i = 0; i < 8; ++i) {
                WCHECK(idle_clis[i].Connect(dos_sock.c_str(), &dcfg) == 0, "T3-DoS idle slot occupied");
            }
            /* Wait past 80ms idle timeout so slow/silent clients are evicted automatically */
            usleep(180000u);
            DijunCamExtCtrlClient fresh_cli;
            WCHECK(fresh_cli.Connect(dos_sock.c_str(), &dcfg) == 0 && fresh_cli.Ping() == 0,
                   "T3-DoS new authorized client admitted & serviced after idle pool eviction");
            struct dijun_cam_ext_server_stats dst{};
            dsrv.GetStats(&dst);
            WCHECK(dst.idle_clients_evicted >= 1u,
                   "T3-DoS server recorded idle_clients_evicted >= 1");
            fresh_cli.Disconnect();
            for (int i = 0; i < 8; ++i) idle_clis[i].Disconnect();
            dsrv.Stop();
            (void)unlink(dos_sock.c_str());
        }
    }

    /* === T4: Pillar 3A - HFR Physical Capability Gate + AOSP ConstrainedHighSpeed 4-Req Batch === */
    {
        struct dijun_hfr_capability_plan cap{};
        struct dijun_hfr_batch_plan plan{};
        WCHECK(dijun_hfr_query_capability(0u, 1920u, 1080u, 240u, false, &cap) == 0 &&
                   cap.supported && !cap.ai_interpolated && cap.native_sensor_fps == 240u &&
                   dijun_hfr_plan_batch(100u, 0u, &cap, &plan) == 0 && plan.count == 4u &&
                   plan.fps_min == 240 && plan.fps_max == 240,
               "T4 Wide 1080p@240fps allowed with ConstrainedHighSpeed 4-req batch");
        WCHECK(dijun_hfr_query_capability(3u, 3840u, 2160u, 120u, false, &cap) == 0 &&
                   cap.supported && cap.native_sensor_fps == 120u,
               "T4 5x Tele 4K@120fps allowed");
        WCHECK(dijun_hfr_query_capability(2u, 1920u, 1080u, 240u, false, &cap) == -ENOTSUP && !cap.supported,
               "T4 Ultrawide 1080p@240fps strictly rejected (-ENOTSUP)");
        WCHECK(dijun_hfr_query_capability(2u, 3840u, 2160u, 120u, false, &cap) == -ENOTSUP && !cap.supported,
               "T4 Ultrawide 4K@120fps strictly rejected (-ENOTSUP)");
        WCHECK(dijun_hfr_query_capability(1u, 1920u, 1080u, 240u, false, &cap) == -ENOTSUP,
               "T4 Front OV32B 240fps strictly rejected");
        WCHECK(dijun_hfr_query_capability(1u, 1920u, 1080u, 960u, true, &cap) == -ENOTSUP,
               "T4 Front OV32B AI 960fps SLMT strictly rejected");
        WCHECK(dijun_hfr_query_capability(0u, 1920u, 1080u, 960u, false, &cap) == -ENOTSUP,
               "T4 physical 960fps without AI SLMT strictly rejected (anti-fake 960fps)");
        WCHECK(dijun_hfr_query_capability(0u, 1920u, 1080u, 960u, true, &cap) == 0 &&
                   cap.supported && cap.ai_interpolated && cap.native_sensor_fps == 240u &&
                   cap.output_fps == 960u && cap.interp_factor == 4u &&
                   strstr(cap.interp_label, DIJUN_SLMT_AI_LABEL_ZH) != nullptr,
               "T4 Wide 1080p@960fps with AI SLMT explicitly flags ai_interpolated=true + AI 插帧");

        /* Real Os4AidlHalBackend::SubmitConstrainedHighSpeedBatch 4-request single-transaction test */
        WaveC1MockProvider mock;
        mock.vendor_tags = build_mock_tags_from_conf(truth_conf);
        Os4AidlHalBackend b;
        init_wc1_backend(b, mock, truth_conf);
        WCHECK(b.ConfigureStreams(0u, 1920u, 1080u, 24, 1920u, 1080u, 24, 0u, 0u, 6u, false,
                                  nullptr, 0u, nullptr, false, 240, 240) == 0,
               "T4 ConstrainedHighSpeed 1080p@240 session configured");

        int fds[4];
        for (int i = 0; i < 4; ++i) fds[i] = make_memfd("hfr_batch", 1920u * 1080u * 3u / 2u, static_cast<uint8_t>(64 + i));
        uint32_t num_proc = 0u;
        WCHECK(b.SubmitConstrainedHighSpeedBatch(
                   100u, DIJUN_AIDL_STREAM_VIDEO, fds, 4u, 1920u, 1080u, 1920u,
                   DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, 240u, nullptr, &num_proc) == 0 &&
                   num_proc == 4u && mock.last_proc_req_count == 4,
               "T4 SubmitConstrainedHighSpeedBatch sent 4 CaptureRequests in 1 AIDL transaction");

        WCHECK(b.SubmitConstrainedHighSpeedBatch(
                   200u, DIJUN_AIDL_STREAM_VIDEO, fds, 4u, 1920u, 1080u, 1920u,
                   DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, 960u, nullptr, &num_proc) == -ENOTSUP,
               "T4 backend rejected illegal native 960fps HFR batch");

        struct dijun_aidl_backend_diag diag{};
        b.GetDiag(&diag);
        WCHECK(diag.hfr_batches_submitted == 1u && diag.hfr_frames_batched == 4u &&
                   diag.hfr_cap_rejects == 1u,
               "T4 backend diag tracked hfr_batches_submitted=1, hfr_frames_batched=4, hfr_cap_rejects=1");

        for (int i = 0; i < 4; ++i) close(fds[i]);
        b.Shutdown();
    }

    /* === T5: Pillar 3B - Dual-Thread Frame Dispatcher (Slow Preview Never Stalls 240fps Video) === */
    {
        HfrTestSink sink;
        sink.preview_sleep_us = 15000u; /* 15ms slow preview consumer (~66fps max if coupled) */
        struct dijun_dual_dispatcher_cfg dcfg{};
        dijun_dual_dispatcher_cfg_init(&dcfg);
        dcfg.preview_min_interval_ns = DIJUN_HFR_PREVIEW_THROTTLE_NS;
        dcfg.on_video_frame = hfr_video_sink_cb;
        dcfg.on_video_ctx = &sink;
        dcfg.on_preview_frame = hfr_preview_sink_cb;
        dcfg.on_preview_ctx = &sink;

        DijunDualThreadFrameDispatcher disp;
        WCHECK(disp.Start(&dcfg) == 0, "T5 DijunDualThreadFrameDispatcher started");

        const uint64_t t0 = mono_us();
        for (uint32_t i = 0u; i < 60u; ++i) {
            int dmabuf_fd = make_memfd("hfr_vframe", 4096u, static_cast<uint8_t>(i & 0xFFu));
            int fence_fd = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
            struct dijun_dual_frame_packet pkt{};
            pkt.frame_number = i + 1u;
            pkt.width = 1920u;
            pkt.height = 1080u;
            pkt.stride = 1920u;
            pkt.byte_size = 4096u;
            pkt.timestamp_ns = static_cast<int64_t>(i + 1u) * 4166666LL;
            pkt.dmabuf_fd = dmabuf_fd;
            pkt.release_fence_fd = fence_fd;
            int sub_rc = disp.SubmitFrame(&pkt, true, true);
            for (int r = 0; r < 10 && sub_rc == -EAGAIN; ++r) {
                usleep(1000u);
                sub_rc = disp.SubmitFrame(&pkt, true, false);
            }
            WCHECK(sub_rc == 0, "T5 SubmitFrame zero-copy succeeded");
            close(dmabuf_fd);
            close(fence_fd);
            usleep(2000u);
        }
        const uint64_t submit_us = mono_us() - t0;
        /* Drain video ring briefly before stop */
        for (int wait = 0; wait < 50 && sink.video_frames.load() < 60u; ++wait) {
            usleep(2000u);
        }
        disp.Stop();

        struct dijun_dual_dispatcher_stats ds{};
        disp.GetStats(&ds);
        WCHECK(sink.video_frames.load() == 60u && ds.video_delivered == 60u,
               "T5 video thread delivered 60/60 zero-copy frames with zero drops");
        WCHECK(sink.preview_frames.load() >= 1u && sink.preview_frames.load() < 30u,
               "T5 preview thread throttled independently without stalling video");
        WCHECK(submit_us < 600000ULL,
               "T5 60 high-speed video frames not stalled by 60x15ms=900ms slow preview");
        WCHECK(ds.fds_duped == ds.fds_closed && ds.fds_duped > 0u,
               "T5 zero-copy dispatcher reclaimed 100% of duped DMA-BUF/Fence FDs");
    }

    /* === T6: Pillar 3C - Real Stock xmi_slmt_4x_*.dlc NNiM Validation + XNN C API + AI 4x === */
    {
        /* P0-4: Strictly zero hardcoded host home paths; resolve via env or relative workspace layout */
        std::string dlc_dir;
        if (const char *env_dlc = getenv("DIJUN_SLMT_DLC_DIR")) {
            dlc_dir = env_dlc;
        }
        const std::string rel_candidates[2] = {
            bsp_root + "/../../outputs/closed-source-inventory-20261208/"
                       "userspace-closed-source/07-os4-supplement-camera-full-stack/odm/etc/camera",
            bsp_root + "/../../../../dijun/outputs/closed-source-inventory-20261208/"
                       "userspace-closed-source/07-os4-supplement-camera-full-stack/odm/etc/camera",
        };
        if (dlc_dir.empty()) {
            for (const auto &cand : rel_candidates) {
                char resolved[PATH_MAX];
                if (realpath(cand.c_str(), resolved) != nullptr) {
                    struct stat cst{};
                    const std::string rdir(resolved);
                    if (stat((rdir + "/xmi_slmt_4x_1080p.dlc").c_str(), &cst) == 0) {
                        dlc_dir = rdir;
                        break;
                    }
                }
            }
        }
        const std::string dlc_1080 = dlc_dir.empty() ? std::string() : (dlc_dir + "/xmi_slmt_4x_1080p.dlc");
        const std::string dlc_720 = dlc_dir.empty() ? std::string() : (dlc_dir + "/xmi_slmt_4x_720p.dlc");

        struct stat st1080{};
        if (!dlc_1080.empty() && stat(dlc_1080.c_str(), &st1080) == 0) {
            struct dijun_slmt_dlc_info i1080{}, i720{};
            WCHECK(dijun_slmt_validate_dlc_file(dlc_1080.c_str(), &i1080) == 0 &&
                       i1080.valid && i1080.version_major == 1u && i1080.version_minor == 1u &&
                       i1080.file_size_bytes == 5616060ULL &&
                       strcmp(i1080.input_names[0], "input_y") == 0 &&
                       strcmp(i1080.output_names[0], "out_y_relu") == 0,
                   "T6 stock xmi_slmt_4x_1080p.dlc NNiM v1.1 header & exact payload verified (5,616,060 B)");
            WCHECK(dijun_slmt_validate_dlc_file(dlc_720.c_str(), &i720) == 0 &&
                       i720.valid && i720.file_size_bytes == 5077772ULL &&
                       strcmp(i720.input_names[1], "input_uv") == 0 &&
                       strcmp(i720.output_names[1], "out_uv_relu") == 0,
                   "T6 stock xmi_slmt_4x_720p.dlc NNiM v1.1 header & exact payload verified (5,077,772 B)");
        }

        const std::string bad_dlc = scratch + "/corrupt_slmt.dlc";
        FILE *cf = fopen(bad_dlc.c_str(), "wb");
        if (cf) {
            const char junk[32] = "NOT_NNIM_HEADER_123456789012345";
            fwrite(junk, 1u, sizeof(junk), cf);
            fclose(cf);
        }
        struct dijun_slmt_dlc_info bad_info{};
        WCHECK(dijun_slmt_validate_dlc_file(bad_dlc.c_str(), &bad_info) < 0 && !bad_info.valid,
               "T6 corrupt DLC rejected fail-closed");
        WCHECK(dijun_slmt_validate_dlc_file("/odm/etc/camera/../evil.dlc", &bad_info) == -EINVAL,
               "T6 path-traversal DLC rejected with -EINVAL");
        (void)unlink(bad_dlc.c_str());

        const uint32_t w = 64u, h = 48u, stride = 64u;
        const size_t nbytes = static_cast<size_t>(stride) * static_cast<size_t>(h) * 3u / 2u;
        std::vector<uint8_t> f0(nbytes, 40u);
        std::vector<uint8_t> f1(nbytes, 200u);

        /* Path A: Mock NPU predictor + real stock DLC validation */
        {
            DijunSlmt4xInterpolator interp;
            struct dijun_slmt_mock_ops mops{&mock_slmt_infer_mid, nullptr};
            WCHECK(interp.Init(w, h, 240u, dlc_1080.c_str(), &mops) == 0 &&
                       interp.backend_kind() == DIJUN_SLMT_BACKEND_MOCK,
                   "T6 SLMT 4x interpolator Init succeeded with Mock backend");

            std::vector<SlmtCollectedFrame> out_frames;
            WCHECK(interp.InterpolatePair(
                       f0.data(), f1.data(), stride, nbytes,
                       1000000LL, 5166666LL, slmt_collect_cb, &out_frames) == 0 &&
                       out_frames.size() == 4u,
                   "T6 InterpolatePair emitted 4 frames (1 anchor + 3 AI-interpolated)");
            WCHECK(out_frames[0].first_y == 40u && out_frames[1].first_y == 80u &&
                       out_frames[2].first_y == 120u && out_frames[3].first_y == 160u,
                   "T6 4x intermediate pixel intensities exact (40 / 80 / 120 / 160)");
            WCHECK(out_frames[0].meta.timestamp_ns == 1000000LL &&
                       out_frames[1].meta.timestamp_ns > out_frames[0].meta.timestamp_ns &&
                       out_frames[2].meta.timestamp_ns > out_frames[1].meta.timestamp_ns &&
                       out_frames[3].meta.timestamp_ns > out_frames[2].meta.timestamp_ns &&
                       out_frames[3].meta.timestamp_ns < 5166666LL,
                   "T6 interpolated timestamps strictly monotonic");
            for (size_t k = 0u; k < out_frames.size(); ++k) {
                WCHECK(out_frames[k].meta.ai_interpolated &&
                           out_frames[k].meta.interp_factor == 4u &&
                           out_frames[k].meta.native_sensor_fps == 240u &&
                           out_frames[k].meta.output_fps == 960u &&
                           strstr(out_frames[k].meta.label, DIJUN_SLMT_AI_LABEL_ZH) != nullptr,
                       "T6 mandatory honest AI 插帧 label present on every output frame");
            }
            WCHECK(!out_frames[0].meta.is_synthesized_frame &&
                       out_frames[1].meta.is_synthesized_frame &&
                       out_frames[2].meta.is_synthesized_frame &&
                       out_frames[3].meta.is_synthesized_frame,
                   "T6 anchor vs synthesized sub_index flags accurate");
            interp.Shutdown();
        }

        /* Path B: Graceful CPU temporal fallback when DLC/NPU unavailable */
        {
            DijunSlmt4xInterpolator cpu_interp;
            WCHECK(cpu_interp.Init(w, h, 240u, "/nonexistent/missing_slmt.dlc", nullptr) == 0 &&
                       cpu_interp.backend_kind() == DIJUN_SLMT_BACKEND_CPU_FALLBACK,
                   "T6 missing DLC gracefully degraded to CPU temporal fallback");
            std::vector<SlmtCollectedFrame> out_frames;
            WCHECK(cpu_interp.InterpolatePair(
                       f0.data(), f1.data(), stride, nbytes,
                       0LL, 4000000LL, slmt_collect_cb, &out_frames) == 0 &&
                       out_frames.size() == 4u &&
                       out_frames[2].first_y == 120u &&
                       out_frames[2].meta.ai_interpolated &&
                       out_frames[2].meta.backend_used == DIJUN_SLMT_BACKEND_CPU_FALLBACK,
                   "T6 CPU fallback interpolated accurately and still flagged ai_interpolated=true");
            cpu_interp.Shutdown();
        }

        /* Path C (P0-3): Real libxnn.so C API runtime chain (XNNPredictor_create ->
         * getInput(0/1) -> mutableDataWithSize -> run -> getOutput(0/1) -> getAddr -> free) */
        {
            struct FakeXnnTensor {
                std::vector<uint8_t> buf;
            };
            struct FakeXnnPredictor {
                FakeXnnTensor in_y, in_uv, out_y, out_uv;
                int32_t saw_power_mode = 0;
                int32_t saw_target_type = 0;
                int32_t saw_threads = 0;
                int32_t saw_precision = 0;
                uint32_t run_calls = 0u;
                bool fail_run = false;
            };
            static FakeXnnPredictor *g_last_xnn = nullptr;
            static uint32_t g_xnn_freed = 0u;
            g_last_xnn = nullptr;
            g_xnn_freed = 0u;

            struct dijun_xnn_runtime_ops xops{};
            xops.create = [](void **out_p, const struct dijun_xnn_c_config *cfg) -> int32_t {
                if (!out_p || !cfg) return -1;
                auto *p = new FakeXnnPredictor();
                p->saw_power_mode = cfg->power_mode;
                p->saw_target_type = cfg->target_type;
                p->saw_threads = cfg->threads;
                p->saw_precision = cfg->precision;
                *out_p = p;
                g_last_xnn = p;
                return 0;
            };
            xops.get_input = [](void *pred, uint32_t idx) -> void * {
                auto *p = static_cast<FakeXnnPredictor *>(pred);
                if (!p) return nullptr;
                return (idx == 0u) ? static_cast<void *>(&p->in_y)
                                   : ((idx == 1u) ? static_cast<void *>(&p->in_uv) : nullptr);
            };
            xops.get_output = [](void *pred, uint32_t idx) -> void * {
                auto *p = static_cast<FakeXnnPredictor *>(pred);
                if (!p) return nullptr;
                return (idx == 0u) ? static_cast<void *>(&p->out_y)
                                   : ((idx == 1u) ? static_cast<void *>(&p->out_uv) : nullptr);
            };
            xops.tensor_mutable_data_with_size = [](void *t, size_t sz) -> void * {
                auto *ft = static_cast<FakeXnnTensor *>(t);
                if (!ft) return nullptr;
                ft->buf.resize(sz);
                return ft->buf.data();
            };
            xops.tensor_get_addr = [](void *t) -> void * {
                auto *ft = static_cast<FakeXnnTensor *>(t);
                return (ft && !ft->buf.empty()) ? static_cast<void *>(ft->buf.data()) : nullptr;
            };
            xops.run = [](void *pred) -> int32_t {
                auto *p = static_cast<FakeXnnPredictor *>(pred);
                if (!p || p->fail_run) return -5;
                ++p->run_calls;
                const size_t y_plane = p->in_y.buf.size() / 2u;
                const size_t uv_plane = p->in_uv.buf.size() / 2u;
                p->out_y.buf.resize(y_plane * 3u);
                p->out_uv.buf.resize(uv_plane * 3u);
                for (size_t s = 1u; s <= 3u; ++s) {
                    const uint32_t wa = static_cast<uint32_t>(4u - s);
                    const uint32_t wb = static_cast<uint32_t>(s);
                    for (size_t i = 0u; i < y_plane; ++i) {
                        p->out_y.buf[(s - 1u) * y_plane + i] = static_cast<uint8_t>(
                            (static_cast<uint32_t>(p->in_y.buf[i]) * wa +
                             static_cast<uint32_t>(p->in_y.buf[y_plane + i]) * wb + 2u) >> 2);
                    }
                    for (size_t i = 0u; i < uv_plane; ++i) {
                        p->out_uv.buf[(s - 1u) * uv_plane + i] = static_cast<uint8_t>(
                            (static_cast<uint32_t>(p->in_uv.buf[i]) * wa +
                             static_cast<uint32_t>(p->in_uv.buf[uv_plane + i]) * wb + 2u) >> 2);
                    }
                }
                return 0;
            };
            xops.free_predictor = [](void *pred) -> int32_t {
                auto *p = static_cast<FakeXnnPredictor *>(pred);
                delete p;
                ++g_xnn_freed;
                return 0;
            };

            DijunSlmt4xInterpolator xinterp;
            WCHECK(xinterp.InitWithXnnOps(w, h, 240u, dlc_1080.c_str(), &xops) == 0 &&
                       xinterp.backend_kind() == DIJUN_SLMT_BACKEND_XNN_NPU &&
                       g_last_xnn != nullptr &&
                       g_last_xnn->saw_power_mode == 2 &&
                       g_last_xnn->saw_target_type == 5 &&
                       g_last_xnn->saw_threads == 2 &&
                       g_last_xnn->saw_precision == 1,
                   "T6 XNN C API predictor created with binary-verified NPU XnnCConfig ABI");

            std::vector<SlmtCollectedFrame> xframes;
            WCHECK(xinterp.InterpolatePair(
                       f0.data(), f1.data(), stride, nbytes,
                       2000000LL, 6166666LL, slmt_collect_cb, &xframes) == 0 &&
                       xframes.size() == 4u &&
                       xinterp.xnn_runs_ok() == 1u &&
                       g_last_xnn->run_calls == 1u &&
                       xframes[1].first_y == 80u && xframes[2].first_y == 120u && xframes[3].first_y == 160u &&
                       xframes[1].meta.backend_used == DIJUN_SLMT_BACKEND_XNN_NPU &&
                       xframes[1].meta.ai_interpolated &&
                       strstr(xframes[1].meta.label, DIJUN_SLMT_AI_LABEL_ZH) != nullptr,
                   "T6 XNNPredictor_run executed end-to-end with AI 插帧 annotation");

            /* Inject XNN runtime error -> must degrade gracefully to CPU fallback */
            g_last_xnn->fail_run = true;
            std::vector<SlmtCollectedFrame> fbf;
            WCHECK(xinterp.InterpolatePair(
                       f0.data(), f1.data(), stride, nbytes,
                       6166666LL, 10333332LL, slmt_collect_cb, &fbf) == 0 &&
                       fbf.size() == 4u &&
                       fbf[2].meta.backend_used == DIJUN_SLMT_BACKEND_CPU_FALLBACK &&
                       xinterp.fallback_count() >= 3u,
                   "T6 XNN runtime failure degrades gracefully to CPU temporal blend");

            xinterp.Shutdown();
            WCHECK(g_xnn_freed == 1u, "T6 XNNPredictor_free invoked cleanly on Shutdown");
        }
    }

    /* === T7: Pillar 4A - 14-bit UltraRAW Capture & TIFF/EP DNG 1.4 Byte-Level Verification === */
    {
        struct dijun_ultraraw_capability ucap{};
        WCHECK(dijun_ultraraw_query_capability(0u, DIJUN_ULTRARAW_MODE_14BIT_12MP, true, true, &ucap) == 0 &&
                   ucap.supported && ucap.stock_softlock_bypassed && ucap.bit_depth == 14u &&
                   ucap.white_level == 16383u && ucap.hal_op_mode == 0x900Bu,
               "T7 rear 12MP 14-bit UltraRAW capability verified (0x900B, WhiteLevel=16383)");
        WCHECK(dijun_ultraraw_query_capability(4u, DIJUN_ULTRARAW_MODE_14BIT_50MP, true, true, &ucap) == 0 &&
                   ucap.supported && ucap.max_width == 8192u && ucap.hal_op_mode == 0x900Cu,
               "T7 rear 50MP 14-bit HD UltraRAW capability verified (0x900C, 8192x6144)");
        WCHECK(dijun_ultraraw_query_capability(1u, DIJUN_ULTRARAW_MODE_14BIT_12MP, true, true, &ucap) == -ENOTSUP,
               "T7 front OV32B UltraRAW strictly rejected (-ENOTSUP)");

        WaveC1MockProvider mock;
        mock.vendor_tags = build_mock_tags_from_conf(truth_conf);
        Os4AidlHalBackend b;
        init_wc1_backend(b, mock, truth_conf);

        const uint32_t rw = 64u, rh = 48u, rstride = rw * 2u;
        const size_t rbytes = static_cast<size_t>(rstride) * static_cast<size_t>(rh);
        int rfd = make_memfd("ultraraw14", rbytes, 0u);
        uint8_t *rmap = static_cast<uint8_t *>(mmap(nullptr, rbytes, PROT_READ | PROT_WRITE, MAP_SHARED, rfd, 0));
        WCHECK(rmap != MAP_FAILED, "T7 RAW16 test memfd mapped");
        for (uint32_t y = 0u; y < rh; ++y) {
            for (uint32_t x = 0u; x < rw; ++x) {
                uint16_t val = static_cast<uint16_t>(1024u + ((x * 73u + y * 131u) % 15000u));
                rmap[y * rstride + x * 2u + 0u] = static_cast<uint8_t>(val & 0xFFu);
                rmap[y * rstride + x * 2u + 1u] = static_cast<uint8_t>((val >> 8) & 0xFFu);
            }
        }

        struct dijun_isp_render_params rparams{};
        rparams.sensor_id = 0u;
        rparams.width = rw;
        rparams.height = rh;
        rparams.stride = rstride;
        rparams.exposure_us = 10000u;
        rparams.iso_gain = 100u;

        std::vector<uint8_t> dng_buf(rbytes + 65536u, 0u);
        size_t dng_len = 0u;
        struct dijun_dng_validation_result dres{};
        WCHECK(b.CaptureUltraRaw14Bit(
                   DIJUN_ULTRARAW_MODE_14BIT_12MP, &rparams, rfd, rmap, rbytes, nullptr,
                   dng_buf.data(), dng_buf.size(), &dng_len, &dres) == 0 &&
                   dres.valid && dres.width == rw && dres.height == rh &&
                   dres.bits_per_sample == 16u && dres.photometric == 32803u &&
                   dres.white_level == 16383u && dres.dng_version[0] == 1u && dres.dng_version[1] >= 4u,
               "T7 CaptureUltraRaw14Bit produced verified 14-bit TIFF/EP DNG 1.4 container");

        rmap[0] = 0x00u;
        rmap[1] = 0x40u; /* 16384 > 16383 */
        struct dijun_ultraraw_sample_stats sstats{};
        WCHECK(dijun_ultraraw_validate_raw16_samples(rmap, rbytes, rw, rh, rstride, &sstats) == -ERANGE &&
                   sstats.overflow_count >= 1u,
               "T7 14-bit overflow sample (>16383) rejected with -ERANGE");

        std::vector<uint8_t> zero_raw(rbytes, 0u);
        WCHECK(dijun_ultraraw_validate_raw16_samples(zero_raw.data(), rbytes, rw, rh, rstride, &sstats) == -EBADMSG,
               "T7 all-zero RAW16 buffer rejected with -EBADMSG");

        dng_buf[0] = 'X';
        struct dijun_dng_validation_result bad_dres{};
        WCHECK(dijun_dng_validate_container(dng_buf.data(), dng_len, rw, rh, 16383u, &bad_dres) == -EBADMSG &&
                   !bad_dres.valid,
               "T7 corrupted TIFF header rejected by DNG container validator");
        dng_buf[0] = 'I';
        WCHECK(dijun_dng_validate_container(dng_buf.data(), dng_len / 2u, rw, rh, 16383u, &bad_dres) == -EBADMSG,
               "T7 truncated DNG rejected by strip bounds check");

        munmap(rmap, rbytes);
        close(rfd);
        b.Shutdown();
    }

    /* === T8: Pillar 4B - Two-Stage DPS (IPostProcService + IBGService) + Queue Cap + Timeout Reaper === */
    {
        WaveC1MockProvider mock;
        mock.vendor_tags = build_mock_tags_from_conf(truth_conf);
        Os4AidlHalBackend b;
        init_wc1_backend(b, mock, truth_conf);

        DijunDpsSessionManager dps;
        dps.Configure(4u, 3000u);
        DpsCbRecord rec;
        dps.SetCompletionCallback(dps_cb_observer, &rec);
        b.AttachDpsSessionManager(&dps);

        WCHECK(b.ProbePostProcService() == 0, "T8 ProbePostProcService discovered IPostProcService/default");
        WCHECK(b.NotifyBgServiceRequestCompleted(501LL, "IMG_DPS_501.jpg") == 0 &&
                   mock.bg_req_completed_calls == 1u && mock.bg_img_name_calls == 1u &&
                   mock.last_bg_img_name == "IMG_DPS_501.jpg",
               "T8 NotifyBgServiceRequestCompleted invoked IBGService tx=4 & tx=8");

        uint64_t jids[4] = {0};
        for (int i = 0; i < 4; ++i) {
            char nm[48];
            snprintf(nm, sizeof(nm), "IMG_DPS_%d.jpg", 501 + i);
            int fd1 = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
            int fd2 = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
            WCHECK(dps.SubmitStage1Job(501u + static_cast<uint32_t>(i), 0u, nm, fd1, fd2, 1000ULL, 2000u, &jids[i]) == 0,
                   "T8 DPS Stage-1 job submitted");
            WCHECK(dps.MarkStage1QuickviewDelivered(jids[i], 1010ULL) == 0,
                   "T8 DPS Stage-1 quickview marked");
        }
        int extra_fd = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
        WCHECK(dps.SubmitStage1Job(599u, 0u, "IMG_OVERFLOW.jpg", extra_fd, -1, 1020ULL, 2000u, nullptr) == -EBUSY,
               "T8 DPS bounded queue rejected 5th pending job with -EBUSY (and closed owned FD)");

        /* Deliver real encoded IBGService::IEventCallback tx=4 (onCaptureCompleted) */
        {
            uint8_t buf[512], rbuf[256];
            struct dijun_aidl_parcel_buf in{}, rep{};
            dijun_aidl_parcel_init(&in, buf, sizeof(buf));
            dijun_aidl_parcel_init(&rep, rbuf, sizeof(rbuf));
            dijun_aidl_parcel_write_interface_token(&in, DIJUN_AIDL_BG_CB_DESCRIPTOR);
            dijun_aidl_parcel_write_string16(&in, "IMG_DPS_501.jpg");
            dijun_aidl_parcel_write_i32(&in, 501);
            dijun_aidl_parcel_write_string16(&in, "stage2_done");
            WCHECK(b.HandleCallbackTransactionForTarget(
                       DIJUN_AIDL_LOCAL_BG_CB_PTR, DIJUN_AIDL_TX_BG_CB_CAPTURE_DONE, &in, &rep) == 0,
                   "T8 IEventCallback tx=4 onCaptureCompleted decoded & dispatched to DPS manager");
        }
        /* Deliver tx=5 (onCaptureFailed) */
        {
            uint8_t buf[512], rbuf[256];
            struct dijun_aidl_parcel_buf in{}, rep{};
            dijun_aidl_parcel_init(&in, buf, sizeof(buf));
            dijun_aidl_parcel_init(&rep, rbuf, sizeof(rbuf));
            dijun_aidl_parcel_write_interface_token(&in, DIJUN_AIDL_BG_CB_DESCRIPTOR);
            dijun_aidl_parcel_write_string16(&in, "IMG_DPS_502.jpg");
            dijun_aidl_parcel_write_i32(&in, 502);
            dijun_aidl_parcel_write_string16(&in, "mivi_postproc_err");
            WCHECK(b.HandleCallbackTransactionForTarget(
                       DIJUN_AIDL_LOCAL_BG_CB_PTR, DIJUN_AIDL_TX_BG_CB_CAPTURE_FAIL, &in, &rep) == 0,
                   "T8 IEventCallback tx=5 onCaptureFailed decoded & dispatched to DPS manager");
        }
        uint32_t reaped = b.ReapExpiredDpsJobs(5000ULL);
        WCHECK(reaped == 2u, "T8 Os4AidlHalBackend::ReapExpiredDpsJobs reclaimed 2 expired jobs");
        struct dijun_aidl_backend_diag d8{};
        b.GetDiag(&d8);
        WCHECK(d8.dps_timeouts_reaped == 2u && d8.postproc_registered,
               "T8 P1-2 diag_.dps_timeouts_reaped == 2 and InitCoreIo auto-probed PostProcService");

        struct dijun_dps_stats dstats{};
        dps.GetStats(&dstats);
        WCHECK(dstats.jobs_completed == 1u && dstats.jobs_failed == 1u &&
                   dstats.jobs_timed_out == 2u && dstats.current_pending == 0u &&
                   dstats.jobs_rejected_queue_full == 1u &&
                   dstats.fds_owned_acquired == dstats.fds_owned_closed &&
                   dstats.fds_owned_acquired == 8u,
               "T8 DPS stats consistent & 8/8 owned FDs deterministically closed");
        WCHECK(rec.completed.load() == 1u && rec.failed.load() == 1u && rec.timed_out.load() == 2u,
               "T8 DPS out-of-lock completion callbacks fired for all 4 jobs");

        dps.Configure(16u, 5000u);
        std::atomic<int> dps_err{0};
        pthread_t dth[4];
        DpsThreadArg darg[4];
        for (uint32_t i = 0u; i < 4u; ++i) {
            darg[i] = {&dps, i, &dps_err};
            pthread_create(&dth[i], nullptr, dps_concurrent_worker, &darg[i]);
        }
        for (uint32_t i = 0u; i < 4u; ++i) pthread_join(dth[i], nullptr);
        WCHECK(dps_err.load() == 0, "T8 4-thread DPS concurrency stress passed TSan cleanly");

        WCHECK(b.ClosePostProcService() == 0 && mock.postproc_close_calls >= 1u,
               "T8 ClosePostProcService sent IPostProcService tx=2 close()");
        b.AttachDpsSessionManager(nullptr);
        b.Shutdown();
    }

    /* === T9: Pillar 4C - <120ms HMOS Camera.hap <-> AnCo MiuiCamera.apk Arbiter Alignment === */
    {
        WaveC1MockProvider mock;
        mock.vendor_tags = build_mock_tags_from_conf(truth_conf);
        Os4AidlHalBackend b;
        init_wc1_backend(b, mock, truth_conf);
        WCHECK(b.ProbePostProcService() == 0, "T9 PostProcService active before handover");

        DijunDpsSessionManager dps;
        b.AttachDpsSessionManager(&dps);
        int fd_h = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
        WCHECK(dps.SubmitStage1Job(901u, 0u, "IMG_HANDOVER_901.jpg", fd_h, -1, 1000ULL, 5000u, nullptr) == 0,
               "T9 pending DPS job queued before handover");

        DijunArbiterHandoverCoordinator coord;
        coord.SetBudgetMs(120u);
        coord.AttachDpsManager(&dps);
        uint64_t total_us = 0ULL;
        WCHECK(coord.ExecutePauseExclusive(&handover_yield_adapter, &b, &total_us) == 0 &&
                   total_us < 120000ULL,
               "T9 ExecutePauseExclusive completed within <120ms budget");

        struct dijun_dps_stats dstats{};
        dps.GetStats(&dstats);
        struct dijun_handover_budget_stats hstats{};
        coord.GetStats(&hstats);
        struct dijun_aidl_backend_diag bdiag{};
        b.GetDiag(&bdiag);
        WCHECK(dstats.current_pending == 0u && dstats.jobs_canceled == 1u &&
                   dstats.fds_owned_acquired == dstats.fds_owned_closed,
               "T9 handover canceled pending DPS job & closed all FDs before ISP release");
        WCHECK(bdiag.state == DIJUN_AIDL_STATE_YIELDED_ROUTEB && !bdiag.postproc_registered &&
                   hstats.budget_ok_count == 1u && hstats.budget_exceeded_count == 0u,
               "T9 backend yielded cleanly to Route B with 0 budget violations");
        b.AttachDpsSessionManager(nullptr);
        b.Shutdown();

        const std::string cam_sock = scratch + "/cam_arb_t9.v1";
        DijunCamServerCore srv;
        srv.InitStandbyNoHardware(scratch.c_str());
        struct SrvRunArg {
            DijunCamServerCore *srv;
            std::string sock;
            volatile sig_atomic_t stop;
        } sarg{&srv, cam_sock, 0};
        pthread_t srv_th{};
        auto srv_fn = [](void *arg) -> void * {
            auto *sa = static_cast<SrvRunArg *>(arg);
            (void)sa->srv->RunLoop(sa->sock.c_str(), true, &sa->stop);
            return nullptr;
        };
        WCHECK(pthread_create(&srv_th, nullptr, srv_fn, &sarg) == 0,
               "T9 DijunCamServerCore thread started on test cam.v1");
        /* Wait until cam.v1 socket exists (bounded <=500ms) */
        struct stat st_sock{};
        for (int w = 0; w < 100 && stat(cam_sock.c_str(), &st_sock) != 0; ++w) {
            usleep(5000u);
        }
        WCHECK(stat(cam_sock.c_str(), &st_sock) == 0, "T9 cam.v1 socket ready");

        DijunHald8ColorSessionArbiter arb;
        struct dijun_hald8_color_arb_cfg acfg{};
        acfg.cam_sock_path = cam_sock.c_str();
        const std::string dcim_dir = scratch + "/dcim_t9";
        const std::string gal_dir = scratch + "/gal_t9";
        const std::string idx_file = scratch + "/idx_t9.tsv";
        const std::string scn_file = scratch + "/scn_t9.trig";
        const std::string pctl_file = scratch + "/pctl_t9.state";
        acfg.shared_dcim_dir = dcim_dir.c_str();
        acfg.hmos_gallery_dir = gal_dir.c_str();
        acfg.gallery_index_path = idx_file.c_str();
        acfg.scanner_notify_path = scn_file.c_str();
        acfg.provider_ctl_path = pctl_file.c_str();
        WCHECK(arb.Init(&acfg) == 0, "T9 DijunHald8ColorSessionArbiter initialized");
        arb.SetHandoverBudgetMs(120u);

        WCHECK(DijunHald8ColorSessionArbiter::ClassifyContainerPackage("com.android.camera") == DIJUN_CAM_ROUTE_ANCO_B &&
                   DijunHald8ColorSessionArbiter::ClassifyContainerPackage("com.tencent.mm") == DIJUN_CAM_ROUTE_A_SHARE,
               "T9 package classification aligned (MiuiCamera -> Route B, WeChat -> Route A-Share)");

        for (int round = 0; round < 10; ++round) {
            DijunCamClientSession hmos_cli;
            WCHECK(hmos_cli.Connect(cam_sock.c_str()) == 0, "T9 HMOS client connected");
            struct dijun_cam_acquire_resp hresp{};
            WCHECK(hmos_cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &hresp) == 0,
                   "T9 HMOS Camera.hap acquired Route A");
            WCHECK(arb.NotifyContainerAppState("com.android.camera", true, 0u) == 0,
                   "T9 AnCo MiuiCamera acquired Route B");
            WCHECK(arb.NotifyContainerAppState("com.android.camera", false, 0u) == 0,
                   "T9 AnCo MiuiCamera yielded Route B back to HMOS");
            hmos_cli.Disconnect();
        }
        struct dijun_hald8_color_arb_stats astats = arb.stats();
        WCHECK(astats.route_b_acquires == 10u && astats.route_b_releases == 10u &&
                   astats.max_handover_us < 120000ULL && astats.max_yield_handover_us < 120000ULL &&
                   astats.handover_budget_exceeded_count == 0u,
               "T9 10-round HMOS <-> AnCo switching completed with 0 deadlocks & all <120ms");
        arb.Shutdown();
        __atomic_store_n(&sarg.stop, 1, __ATOMIC_RELEASE);
        pthread_join(srv_th, nullptr);
        (void)unlink(cam_sock.c_str());
        (void)unlink(idx_file.c_str());
        (void)unlink(scn_file.c_str());
        (void)unlink(pctl_file.c_str());
        (void)rmdir(dcim_dir.c_str());
        (void)rmdir(gal_dir.c_str());
    }

    /* === T10: Dynamic Extended Wave C1 VendorTag Injection into CaptureRequest === */
    {
        WaveC1MockProvider mock;
        mock.vendor_tags = build_mock_tags_from_conf(truth_conf);
        mock.corrupt_filter_id_type = true;
        Os4AidlHalBackend b;
        init_wc1_backend(b, mock, truth_conf);

        WCHECK(b.ConfigureStreams(4u, 1920u, 1080u, 24, 0u, 0u, 0, 1920u, 1080u, 0u, false,
                                  nullptr, 0u, nullptr) == 0,
               "T10 session configured for Wave C1 extended VendorTag injection");

        struct dijun_cam_settings s{};
        s.hald8_color_color_style = 2u;  /* Hald8Color Mono Nat -> stylizationType=3 */
        s.hald8_color_style_set = 1u;
        s.master_lens_mm = 50u;    /* 50mm Swirly Bokeh */
        s.spatial_dap_vision_mode = 1u;  /* SpatialDap Vision HLG */
        s.ultraraw_mode = 1u;      /* 14-bit UltraRAW */
        s.sdsr_mode = 1u;          /* Enable 120x SDSR */
        s.dps_stage_mode = 1u;     /* Two-stage DPS */

        int fd = make_memfd("wc1_vtag_inj", 1920u * 1080u * 3u / 2u, 128u);
        uint32_t nproc = 0u;
        WCHECK(b.SubmitCaptureRequestEx(
                   42u, DIJUN_AIDL_STREAM_STILL, fd, 1920u, 1080u, 1920u,
                   DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, &s, 1000u, &nproc) == 0,
               "T10 SubmitCaptureRequestEx succeeded with Wave C1 extended settings");
        close(fd);

        uint32_t t_style = 0u, t_focal = 0u, t_hdr = 0u, t_raw14 = 0u, t_sdsr = 0u, t_dps = 0u, t_bad_flt = 0u;
        WCHECK(b.LookupVerifiedVendorTagTyped("hald8_color_stylization_type", 0, &t_style), "T10 resolved hald8_color_stylization_type");
        WCHECK(b.LookupVerifiedVendorTagTyped("master_lens_focal_35mm", 2, &t_focal), "T10 resolved master_lens_focal_35mm");
        WCHECK(b.LookupVerifiedVendorTagTyped("session_enable_video_hdr", 1, &t_hdr), "T10 resolved session_enable_video_hdr (INT32)");
        WCHECK(b.LookupVerifiedVendorTagTyped("raw14_unpacked_enabled", 0, &t_raw14), "T10 resolved raw14_unpacked_enabled");
        WCHECK(b.LookupVerifiedVendorTagTyped("sdsr_mode", 1, &t_sdsr), "T10 resolved sdsr_mode");
        WCHECK(b.LookupVerifiedVendorTagTyped("dps_parallel_snapshot", 0, &t_dps), "T10 resolved dps_parallel_snapshot");
        WCHECK(!b.LookupVerifiedVendorTagTyped("mivi2_filter_id", 1, &t_bad_flt),
               "T10 corrupted BYTE mivi2_filter_id rejected by INT32 LookupVerifiedVendorTagTyped");
        struct dijun_aidl_backend_diag d10{};
        b.GetDiag(&d10);
        WCHECK(d10.vendor_tag_type_mismatches >= 1u,
               "T10 P1-2 diag_.vendor_tag_type_mismatches incremented on VendorTag type mismatch");

        uint8_t u8v = 0u;
        float fv = 0.0f;
        int32_t i32v = 0;
        WCHECK(dijun_android_meta_find_u8(mock.last_req_meta.data(), mock.last_req_meta.size(), t_style, &u8v, 1u, nullptr) && u8v == 3u,
               "T10 CaptureRequest injected stylization_type=3");
        WCHECK(dijun_android_meta_find_f32(mock.last_req_meta.data(), mock.last_req_meta.size(), t_focal, &fv, 1u, nullptr) && fv > 49.5f && fv < 50.5f,
               "T10 CaptureRequest injected focal_length_35mm=50.0");
        WCHECK(dijun_android_meta_find_i32(mock.last_req_meta.data(), mock.last_req_meta.size(), t_hdr, &i32v, 1u, nullptr) && i32v == 1,
               "T10 CaptureRequest injected EnableVideoHDR=1 (INT32)");
        WCHECK(dijun_android_meta_find_u8(mock.last_req_meta.data(), mock.last_req_meta.size(), t_raw14, &u8v, 1u, nullptr) && u8v == 1u,
               "T10 CaptureRequest injected raw14_unpacked_enabled=1");
        WCHECK(dijun_android_meta_find_i32(mock.last_req_meta.data(), mock.last_req_meta.size(), t_sdsr, &i32v, 1u, nullptr) && i32v == 1,
               "T10 CaptureRequest injected sdsr_mode=1");
        WCHECK(dijun_android_meta_find_u8(mock.last_req_meta.data(), mock.last_req_meta.size(), t_dps, &u8v, 1u, nullptr) && u8v == 1u,
               "T10 CaptureRequest injected snapshot_parallel=1");
        b.Shutdown();
    }

    /* === T11: P0-3 + P1-2 Main-Chain Routing (240fps, 4K120 Cap, 0x900B/0x900C, DPS, HFR Batch) === */
    {
        /* 1. True 240fps unlocked on ConstrainedHighSpeed while preserving 120fps default */
        int32_t fps240[2] = {0, 0};
        Os4AidlHalBackend::ResolveSessionFpsRange(DIJUN_OS4_OPMODE_HFR_SLOWMO, 240, 240, fps240);
        WCHECK(fps240[0] == 240 && fps240[1] == 240,
               "T11 ResolveSessionFpsRange(HFR_SLOWMO, 240, 240) -> {240, 240}");
        int32_t fps120[2] = {0, 0};
        Os4AidlHalBackend::ResolveSessionFpsRange(DIJUN_OS4_OPMODE_HFR_SLOWMO, 120, 120, fps120);
        WCHECK(fps120[0] == 120 && fps120[1] == 120,
               "T11 ResolveSessionFpsRange(HFR_SLOWMO, 120, 120) -> {120, 120}");

        /* 2. P1-2 RearMaxAllowedFps unlocks 4K@120 on Wide(0/4) & 5x Tele(3) while capping UW(2) at 60 */
        WCHECK(OHOS::HDI::Camera::RearMaxAllowedFps(0u, OHOS::Camera::OHOS_OP_MODE_VIDEO, 3u, 3840u, 2160u) == 120 &&
                   OHOS::HDI::Camera::RearMaxAllowedFps(4u, OHOS::Camera::OHOS_OP_MODE_VIDEO, 3u, 3840u, 2160u) == 120 &&
                   OHOS::HDI::Camera::RearMaxAllowedFps(3u, OHOS::Camera::OHOS_OP_MODE_VIDEO, 3u, 3840u, 2160u) == 120,
               "T11 P1-2 Wide(0/4) and 5x Tele(3) unlocked to 4K@120fps");
        WCHECK(OHOS::HDI::Camera::RearMaxAllowedFps(2u, OHOS::Camera::OHOS_OP_MODE_VIDEO, 3u, 3840u, 2160u) == 60 &&
                   OHOS::HDI::Camera::RearMaxAllowedFps(2u, OHOS::Camera::OHOS_OP_MODE_HIGH_FRAME_RATE, 3u, 1920u, 1080u) == 120 &&
                   OHOS::HDI::Camera::RearMaxAllowedFps(2u, OHOS::Camera::OHOS_OP_MODE_HIGH_FRAME_RATE, 3u, 1280u, 720u) == 240,
               "T11 P1-2 Ultra-Wide S5KJN1(2) strictly capped at 4K@60, 1080p@120, 720p@240");

        /* 3. P0-3 0x900B / 0x900C UltraRAW opMode routing */
        WCHECK(Os4AidlHalBackend::ResolveHalOpMode(
                   false, 0u, 11u, true, 4096u, 3072u, true, false, 1u) == DIJUN_OS4_OPMODE_ULTRARAW,
               "T11 12MP 14-bit UltraRAW routes to 0x900B (AlgoUltraRaw)");
        WCHECK(Os4AidlHalBackend::ResolveHalOpMode(
                   false, 4u, 11u, true, 8192u, 6144u, true, false, 2u) == DIJUN_OS4_OPMODE_HD_ULTRARAW,
               "T11 50MP 14-bit UltraRAW routes to 0x900C (AlgoManualHdUltraRaw)");

        /* 4. End-to-end CamBackendRouter + Os4AidlHalBackend wiring:
         *    InitCoreIo auto-probes PostProcService, ConfigureStreams routes 0x900B/0x900C,
         *    CaptureStill wires Stage-1 DPS + RAW16 UltraRAW, SubmitHfrFrameBatch wires 4-req HFR */
        const std::string prov_conf = scratch + "/t11_cam_provider.conf";
        {
            FILE *cf = fopen(prov_conf.c_str(), "wb");
            if (cf) {
                fprintf(cf, "enable=1\nbackend_mode=aidl_dual\ncontrol_sock_path=%s/mock_prov.sock\n"
                            "binderfs_mount_dir=%s\nstart_timeout_ms=12000\n",
                        scratch.c_str(), scratch.c_str());
                fclose(cf);
            }
        }
        WaveC1MockProvider mock;
        mock.vendor_tags = build_mock_tags_from_conf(truth_conf);
        CamBackendRouter router;
        WCHECK(router.LoadConfigFile(prov_conf.c_str()) == 0, "T11 CamBackendRouter conf loaded");
        Os4AidlHalBackend &rb = router.aidl_backend();
        mock.backend = &rb;
        struct dijun_aidl_binder_ops bops{
            &wc1_mock_open_binder, &wc1_mock_close_binder, &wc1_mock_transact,
            &wc1_mock_acq_rel, &wc1_mock_acq_rel, &wc1_mock_pump_cb, nullptr
        };
        struct dijun_aidl_lease_ops lops{&wc1_mock_lease_req};
        rb.SetTransportOps(&bops, &mock);
        rb.SetLeaseOps(&lops, &mock);
        WCHECK(router.InitAidlBackend(nullptr, truth_conf.c_str()) == 0,
               "T11 CamBackendRouter::InitAidlBackend succeeded");

        struct dijun_aidl_backend_diag rdiag{};
        rb.GetDiag(&rdiag);
        WCHECK(rdiag.postproc_registered,
               "T11 InitCoreIo auto-probed IPostProcService/default on main chain");

        /* 4a. UltraRAW 12MP (0x900B) via CamBackendRouter::ServerOps()->configure_stream */
        struct dijun_cam_settings ur_s{};
        ur_s.operation_mode = 11u;
        ur_s.ultraraw_mode = 1u;
        ur_s.raw_dng_requested = 1u;
        const struct DijunCamAidlOps *sops = CamBackendRouter::ServerOps();
        WCHECK(sops->configure_stream(&router, 0u, 1920u, 1080u, DIJUN_CAM_WIRE_FMT_NV12,
                                      4096u, 3072u, &ur_s) == 0,
               "T11 ServerOps configure_stream UltraRAW 12MP ok");
        rb.GetDiag(&rdiag);
        WCHECK(rdiag.active_op_mode == DIJUN_OS4_OPMODE_ULTRARAW,
               "T11 live active_op_mode == 0x900B (AlgoUltraRaw)");

        /* 4b. UltraRAW 50MP (0x900C) */
        ur_s.ultraraw_mode = 2u;
        WCHECK(sops->configure_stream(&router, 4u, 1920u, 1080u, DIJUN_CAM_WIRE_FMT_NV12,
                                      8192u, 6144u, &ur_s) == 0,
               "T11 ServerOps configure_stream UltraRAW 50MP ok");
        rb.GetDiag(&rdiag);
        WCHECK(rdiag.active_op_mode == DIJUN_OS4_OPMODE_HD_ULTRARAW,
               "T11 live active_op_mode == 0x900C (AlgoManualHdUltraRaw)");

        /* 4c. Live CaptureStill(DIJUN_AIDL_STILL_RAW16) updates ultraraw_captures_ok */
        {
            const uint32_t rw = 64u, rh = 48u;
            const size_t rbytes = static_cast<size_t>(rw) * rh * 2u;
            int rfd = make_memfd("t11_raw16", rbytes, 0u);
            uint8_t *rmap = static_cast<uint8_t *>(mmap(nullptr, rbytes, PROT_READ | PROT_WRITE, MAP_SHARED, rfd, 0));
            struct dijun_isp_render_params rp{};
            rp.frame_number = 71u;
            rp.sensor_id = 4u;
            rp.width = rw;
            rp.height = rh;
            rp.stride = rw * 2u;
            ur_s.ultraraw_mode = 1u;
            uint32_t out_w = 0u, out_h = 0u;
            uint8_t out_cfa = 0u;
            WCHECK(sops->capture_still_v2(&router, DIJUN_AIDL_STILL_RAW16, &rp, rfd, rmap, rbytes,
                                          0u, &ur_s, &out_w, &out_h, &out_cfa, nullptr, nullptr, nullptr, nullptr) == 0,
                   "T11 ServerOps capture_still_v2(RAW16 UltraRAW) succeeded");
            munmap(rmap, rbytes);
            close(rfd);
            rb.GetDiag(&rdiag);
            WCHECK(rdiag.ultraraw_captures_ok >= 1u, "T11 ultraraw_captures_ok incremented on live RAW16 capture");
        }

        /* 4d. Live CaptureStill with DIJUN_STILL_FLAG_DEFERRED_STAGE1 wires built-in DPS + IBGService */
        {
            struct dijun_cam_settings dps_s{};
            dps_s.operation_mode = 0u;
            dps_s.dps_stage_mode = 1u;
            WCHECK(sops->configure_stream(&router, 4u, 1920u, 1080u, DIJUN_CAM_WIRE_FMT_NV12,
                                          320u, 240u, &dps_s) == 0,
                   "T11 configure_stream for two-stage DPS still ok");
            const size_t nsz = 320u * 240u * 3u / 2u;
            int sfd = make_memfd("t11_dps_still", nsz, 96u);
            uint8_t *smap = static_cast<uint8_t *>(mmap(nullptr, nsz, PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0));
            /* Fill realistic textured NV12 gradient so stride integrity guardrail passes authentically */
            for (uint32_t y = 0u; y < 240u; ++y) {
                for (uint32_t x = 0u; x < 320u; ++x) {
                    smap[y * 320u + x] = static_cast<uint8_t>(32u + ((x + y * 3u) % 180u));
                }
            }
            struct dijun_isp_render_params sp{};
            sp.frame_number = 77u;
            sp.sensor_id = 4u;
            sp.width = 320u;
            sp.height = 240u;
            sp.stride = 320u;
            WCHECK(sops->capture_still_v2(&router, 0u /* DIJUN_AIDL_STILL_STD */, &sp, sfd, smap, nsz,
                                          DIJUN_STILL_FLAG_DEFERRED_STAGE1, &dps_s,
                                          nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr) == 0,
                   "T11 ServerOps capture_still_v2(DEFERRED_STAGE1) succeeded");
            munmap(smap, nsz);
            close(sfd);
            struct dijun_dps_stats dstat{};
            rb.GetDpsSessionManager()->GetStats(&dstat);
            WCHECK(dstat.jobs_submitted >= 1u && dstat.stage1_quickviews >= 1u &&
                       mock.bg_req_completed_calls >= 1u,
                   "T11 two-stage DPS Stage-1 quickview + IBGService tx=4/tx=8 fired on main chain");
            (void)rb.GetDpsSessionManager()->CancelAllPending(-ECANCELED, 999999ULL);
        }

        /* 4e. Live HFR 240fps ConfigureStreams + 4-request SubmitHfrFrameBatch on CamBackendRouter */
        {
            struct dijun_cam_settings hfr_s{};
            hfr_s.operation_mode = 13u;
            hfr_s.hfr_slmt_mode = 2u; /* Native 240fps */
            hfr_s.fps_min = 240;
            hfr_s.fps_max = 240;
            WCHECK(sops->configure_stream(&router, 4u, 1920u, 1080u, DIJUN_CAM_WIRE_FMT_NV12,
                                          0u, 0u, &hfr_s) == 0,
                   "T11 configure_stream HFR 240fps ok");
            int bfds[4];
            for (int i = 0; i < 4; ++i) {
                bfds[i] = make_memfd("t11_hfr_batch", 1920u * 1080u * 3u / 2u, 64u);
            }
            uint32_t batch_proc = 0u;
            WCHECK(router.SubmitHfrFrameBatch(
                       300u, DIJUN_AIDL_STREAM_VIDEO, bfds, 4u, 1920u, 1080u, 1920u,
                       DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, 240u, &hfr_s, &batch_proc, 1000u) == 0 &&
                       batch_proc == 4u,
                   "T11 CamBackendRouter::SubmitHfrFrameBatch(4 reqs @ 240fps, sync wait) succeeded");
            for (int i = 0; i < 4; ++i) close(bfds[i]);
        }

        router.Shutdown();
        (void)unlink(prov_conf.c_str());
    }

    /* === T12: P0-2 End-to-End UDS cam_ext_ctrl.v1 -> DijunCameraHostImpl -> Device -> Server === */
    {
        const std::string cam_sock = scratch + "/cam_t12.v1";
        const std::string ext_sock = scratch + "/cam_ext_ctrl_t12.v1";

        DijunCamServerCore srv;
        srv.InitStandbyNoHardware(scratch.c_str());
        struct T12SrvArg {
            DijunCamServerCore *srv;
            std::string sock;
            volatile sig_atomic_t stop;
        } sarg{&srv, cam_sock, 0};
        pthread_t srv_th{};
        auto srv_fn = [](void *arg) -> void * {
            auto *sa = static_cast<T12SrvArg *>(arg);
            (void)sa->srv->RunLoop(sa->sock.c_str(), true, &sa->stop);
            return nullptr;
        };
        WCHECK(pthread_create(&srv_th, nullptr, srv_fn, &sarg) == 0, "T12 cam server started");
        struct stat ss{};
        for (int i = 0; i < 100 && stat(cam_sock.c_str(), &ss) != 0; ++i) usleep(5000u);

        DijunCamClientSession cli_sess;
        WCHECK(cli_sess.Connect(cam_sock.c_str()) == 0, "T12 cam client connected");

        auto *host_raw = new OHOS::HDI::Camera::DijunCameraHostImpl(&cli_sess);
        OHOS::sptr<OHOS::HDI::HdiBase> host_keep(host_raw);

        struct dijun_cam_ext_server_cfg ecfg{};
        dijun_cam_ext_server_cfg_init(&ecfg);
        ecfg.socket_path = ext_sock.c_str();
        ecfg.allow_self_cred = true;
        ecfg.on_state_changed = &OHOS::HDI::Camera::DijunCameraHostImpl::OnExtCtrlStateChanged;
        ecfg.on_state_changed_ctx = host_raw;

        DijunCamExtCtrlServer ext_srv;
        WCHECK(ext_srv.Start(&ecfg) == 0, "T12 ext_ctrl_srv wired to DijunCameraHostImpl");

        DijunCamExtCtrlClient ext_cli;
        WCHECK(ext_cli.Connect(ext_sock.c_str(), &ecfg) == 0, "T12 ext_ctrl client connected");

        /* Pre-open UDS mutation -> must be inherited by newly opened DijunCameraDeviceImpl */
        struct dijun_cam_ext_state batch{};
        dijun_cam_ext_state_init_default(&batch);
        batch.hald8_color_style = 3u;
        batch.master_lens_mm = 75u;
        batch.spatial_dap_vision_mode = 1u;
        batch.hfr_slmt_mode = 3u;
        batch.ultraraw_mode = 1u;
        batch.dps_stage_mode = 1u;
        batch.ext_mask = 0xFFu;
        WCHECK(ext_cli.ApplyBatch(&batch, nullptr) == 0, "T12 pre-open APPLY_BATCH ok");

        OHOS::sptr<OHOS::HDI::HdiBase> dev_base;
        WCHECK(host_raw->OpenCamera("device/0", nullptr, dev_base) == 0 && dev_base != nullptr,
               "T12 OpenCamera(device/0) succeeded");
        auto *dev_impl = static_cast<OHOS::HDI::Camera::DijunCameraDeviceImpl *>(dev_base.GetRefPtr());

        struct dijun_cam_settings dsnap{};
        dev_impl->SnapshotSettings(&dsnap);
        WCHECK(dsnap.hald8_color_color_style == 3u && dsnap.master_lens_mm == 75u &&
                   dsnap.spatial_dap_vision_mode == 1u && dsnap.hfr_slmt_mode == 3u &&
                   dsnap.fps_max == 240 && dsnap.ultraraw_mode == 1u && dsnap.raw_dng_requested == 1u,
               "T12 newly opened device inherited full UDS cam_ext_ctrl.v1 state");

        /* Live UDS mutation while camera active -> must propagate immediately to active device */
        WCHECK(ext_cli.SetParam(DIJUN_CAM_EXT_OP_SET_MASTER_LENS, 90u, nullptr) == 0 &&
                   ext_cli.SetParam(DIJUN_CAM_EXT_OP_SET_HALD8_COLOR_STYLE, 1u, nullptr) == 0,
               "T12 live SetParam(master_lens=90, hald8_color=1) succeeded");
        /* Allow server thread callback to finish applying */
        for (int w = 0; w < 50; ++w) {
            dev_impl->SnapshotSettings(&dsnap);
            if (dsnap.master_lens_mm == 90u && dsnap.hald8_color_color_style == 1u) break;
            usleep(2000u);
        }
        WCHECK(dsnap.master_lens_mm == 90u && dsnap.hald8_color_color_style == 1u,
               "T12 active device settings live-updated by UDS cam_ext_ctrl.v1 callback");

        ext_cli.Disconnect();
        ext_srv.Stop();
        (void)host_raw->EntireCloseDevice();
        dev_base = nullptr;
        host_keep = nullptr;
        cli_sess.Disconnect();
        __atomic_store_n(&sarg.stop, 1, __ATOMIC_RELEASE);
        pthread_join(srv_th, nullptr);
        (void)unlink(cam_sock.c_str());
    }

    /* === T13: P0-1 End-to-End RunSingleProducerLoop() Dual-Thread HFR Zero-Blackout + SLMT 4x === */
    {
        struct MockSurfParcel {
            std::vector<uint8_t> bytes;
            size_t rpos = 0u;
            std::vector<int> fds;
            size_t rfpos = 0u;
            void put_raw(const void *p, size_t n) {
                const auto *b = static_cast<const uint8_t *>(p);
                bytes.insert(bytes.end(), b, b + n);
            }
            bool get_raw(void *p, size_t n) {
                if (rpos + n > bytes.size()) return false;
                memcpy(p, bytes.data() + rpos, n);
                rpos += n;
                return true;
            }
        };
        struct MockSurfaceState {
            std::atomic<uint32_t> flushed_frames{0u};
            uint32_t slow_delay_us = 0u;
            int backing_fd = -1;
            uint32_t slot_w = 160u;
            uint32_t slot_h = 120u;
            uint32_t slot_stride = 256u;
            bool sent_handle = false;
            pthread_mutex_t mu;
            MockSurfaceState() { pthread_mutex_init(&mu, nullptr); }
            ~MockSurfaceState() {
                if (backing_fd >= 0) close(backing_fd);
                pthread_mutex_destroy(&mu);
            }
        };

        auto make_surf_ops = [](MockSurfaceState *ms) -> OHOS::Camera::DijunParcelOps {
            OHOS::Camera::DijunParcelOps ops{};
            ops.ctx = ms;
            ops.parcel_new = [](void *) -> void * { return new MockSurfParcel(); };
            ops.parcel_del = [](void *, void *p) {
                auto *mp = static_cast<MockSurfParcel *>(p);
                if (mp) {
                    for (size_t i = mp->rfpos; i < mp->fds.size(); ++i) {
                        if (mp->fds[i] >= 0) close(mp->fds[i]);
                    }
                    delete mp;
                }
            };
            ops.write_token = [](void *, const char16_t *, size_t) -> bool { return true; };
            ops.write_i32 = [](void *p, int32_t v) -> bool { static_cast<MockSurfParcel *>(p)->put_raw(&v, 4u); return true; };
            ops.write_u32 = [](void *p, uint32_t v) -> bool { static_cast<MockSurfParcel *>(p)->put_raw(&v, 4u); return true; };
            ops.write_i64 = [](void *p, int64_t v) -> bool { static_cast<MockSurfParcel *>(p)->put_raw(&v, 8u); return true; };
            ops.write_u64 = [](void *p, uint64_t v) -> bool { static_cast<MockSurfParcel *>(p)->put_raw(&v, 8u); return true; };
            ops.write_bool = [](void *p, bool v) -> bool { uint8_t b = v ? 1u : 0u; static_cast<MockSurfParcel *>(p)->put_raw(&b, 1u); return true; };
            ops.write_str = [](void *, const char *) -> bool { return true; };
            ops.write_fd = [](void *, int) -> bool { return true; };
            ops.read_i32 = [](void *p, int32_t *o) -> bool { return static_cast<MockSurfParcel *>(p)->get_raw(o, 4u); };
            ops.read_u32 = [](void *p, uint32_t *o) -> bool { return static_cast<MockSurfParcel *>(p)->get_raw(o, 4u); };
            ops.read_i64 = [](void *p, int64_t *o) -> bool { return static_cast<MockSurfParcel *>(p)->get_raw(o, 8u); };
            ops.read_u64 = [](void *p, uint64_t *o) -> bool { return static_cast<MockSurfParcel *>(p)->get_raw(o, 8u); };
            ops.read_dbl = [](void *p, double *o) -> bool { return static_cast<MockSurfParcel *>(p)->get_raw(o, 8u); };
            ops.read_bool = [](void *p, bool *o) -> bool {
                uint8_t b = 0u;
                if (!static_cast<MockSurfParcel *>(p)->get_raw(&b, 1u)) return false;
                *o = (b != 0u);
                return true;
            };
            ops.read_str = [](void *, std::string *o) -> bool { if (o) o->clear(); return true; };
            ops.read_fd = [](void *p) -> int {
                auto *mp = static_cast<MockSurfParcel *>(p);
                if (!mp || mp->rfpos >= mp->fds.size()) return -1;
                return mp->fds[mp->rfpos++];
            };
            ops.read_u32_vec = [](void *, std::vector<uint32_t> *o) -> bool { if (o) o->clear(); return true; };
            ops.send_request = [](void *ctx, void *, uint32_t code, const void *, void *reply, bool, int32_t) -> int32_t {
                auto *s = static_cast<MockSurfaceState *>(ctx);
                auto *rp = static_cast<MockSurfParcel *>(reply);
                if (!s || !rp) return -EINVAL;
                int32_t zero = 0;
                if (code == OHOS::Camera::DIJUN_BP_CONNECT ||
                    code == OHOS::Camera::DIJUN_BP_CANCEL_BUFFER ||
                    code == OHOS::Camera::DIJUN_BP_CLEAN_CACHE ||
                    code == OHOS::Camera::DIJUN_BP_DISCONNECT) {
                    rp->put_raw(&zero, 4u);
                    return 0;
                }
                if (code == OHOS::Camera::DIJUN_BP_FLUSH_BUFFER) {
                    if (s->slow_delay_us > 0u) usleep(s->slow_delay_us);
                    s->flushed_frames.fetch_add(1u, std::memory_order_relaxed);
                    rp->put_raw(&zero, 4u);
                    return 0;
                }
                if (code == OHOS::Camera::DIJUN_BP_REQUEST_BUFFER) {
                    pthread_mutex_lock(&s->mu);
                    const uint32_t seq = 1u;
                    const bool send_h = !s->sent_handle;
                    s->sent_handle = true;
                    const int bfd = s->backing_fd;
                    const uint32_t sw = s->slot_w;
                    const uint32_t sh = s->slot_h;
                    const uint32_t ss = s->slot_stride;
                    pthread_mutex_unlock(&s->mu);

                    rp->put_raw(&zero, 4u);
                    rp->put_raw(&seq, 4u);
                    uint8_t hb = send_h ? 1u : 0u;
                    rp->put_raw(&hb, 1u);
                    if (send_h) {
                        uint32_t z0 = 0u;
                        int32_t w = static_cast<int32_t>(sw);
                        int32_t st = static_cast<int32_t>(ss);
                        int32_t h = static_cast<int32_t>(sh);
                        int32_t sz = static_cast<int32_t>(ss * sh * 3u / 2u);
                        int32_t fmt = OHOS::Camera::DIJUN_PIXEL_FMT_YCBCR_420_SP;
                        uint64_t use = 0x3ULL;
                        uint64_t phy = 0ULL;
                        uint8_t one = 1u;
                        uint8_t fls = 0u;
                        rp->put_raw(&z0, 4u);
                        rp->put_raw(&z0, 4u);
                        rp->put_raw(&w, 4u);
                        rp->put_raw(&st, 4u);
                        rp->put_raw(&h, 4u);
                        rp->put_raw(&sz, 4u);
                        rp->put_raw(&fmt, 4u);
                        rp->put_raw(&use, 8u);
                        rp->put_raw(&phy, 8u);
                        rp->put_raw(&one, 1u);
                        rp->fds.push_back(fcntl(bfd, F_DUPFD_CLOEXEC, 0));
                        rp->put_raw(&fls, 1u);
                        rp->put_raw(&zero, 4u);
                        rp->put_raw(&zero, 4u);
                        rp->put_raw(&w, 4u);
                        rp->put_raw(&h, 4u);
                        rp->put_raw(&use, 8u);
                    }
                    uint32_t ecnt = 0u;
                    int32_t no_fence = -1;
                    rp->put_raw(&ecnt, 4u);
                    rp->put_raw(&no_fence, 4u);
                    return 0;
                }
                rp->put_raw(&zero, 4u);
                return 0;
            };
            return ops;
        };

        const std::string cam_sock = scratch + "/cam_t13.v1";
        /* Wave C4: DijunCamServerCore routes hardware streaming strictly via Os4AidlHalBackend;
         * wire lightweight mock DijunCamAidlOps so T13 exercises live dual-thread HFR+SLMT. */
        struct T13MockAidlCtx {
            uint32_t frame_seq = 0u;
        } t13_mock{};
        static const struct DijunCamAidlOps kT13MockAidlOps = []() {
            struct DijunCamAidlOps o{};
            o.init = [](void *) -> int { return 0; };
            o.init_standby = [](void *) -> int { return 0; };
            o.ensure_ready = [](void *) -> int { return 0; };
            o.release_idle_lease = [](void *) -> int { return 0; };
            o.shutdown = [](void *) {};
            o.enum_sensors = [](void *, struct dijun_cam_sensor_desc *out, uint32_t max_d) -> uint32_t {
                if (!out || max_d == 0u) return 0u;
                uint32_t n = (max_d < 5u) ? max_d : 5u;
                for (uint32_t i = 0u; i < n; ++i) {
                    memset(&out[i], 0, sizeof(out[i]));
                    out[i].sensor_id = i;
                    out[i].facing = (i == 1u) ? 1u : 0u;
                    out[i].orientation = (i == 1u) ? 270 : 90;
                    out[i].active_width = 4096u;
                    out[i].active_height = 3072u;
                    out[i].preview_width = 160u;
                    out[i].preview_height = 120u;
                    out[i].hal_backend = DIJUN_CAM_BACKEND_OS4_HW;
                    out[i].online = 1u;
                    snprintf(out[i].camera_id, sizeof(out[i].camera_id), "device/%u", i);
                    snprintf(out[i].sensor_name, sizeof(out[i].sensor_name), "mock_%u", i);
                }
                return n;
            };
            o.fill_hal_status = [](void *, struct dijun_os4_hal_status *st) {
                if (!st) return;
                memset(st, 0, sizeof(*st));
                st->backend = DIJUN_CAM_BACKEND_OS4_HW;
                st->hw_camera_count = 5u;
            };
            o.configure_stream = [](void *, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t,
                                    const struct dijun_cam_settings *) -> int { return 0; };
            o.stop_stream = [](void *) -> int { return 0; };
            o.route_zoom = [](void *, uint32_t z, uint32_t, uint32_t *osid, uint32_t *oz) -> int {
                if (osid) *osid = 4u;
                if (oz) *oz = z;
                return 0;
            };
            o.submit_frame = [](void *ctx, int32_t, const struct dijun_isp_render_params *p, int fd,
                                const struct dijun_cam_settings *) -> int {
                auto *mc = static_cast<T13MockAidlCtx *>(ctx);
                uint32_t seq = ++mc->frame_seq;
                if (fd >= 0 && p && p->stride >= p->width && p->height > 0u) {
                    size_t bytes = static_cast<size_t>(p->stride) * p->height * 3u / 2u;
                    void *m = mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
                    if (m != MAP_FAILED) {
                        uint8_t *b = static_cast<uint8_t *>(m);
                        memset(b, static_cast<int>(40u + (seq * 17u) % 180u), static_cast<size_t>(p->stride) * p->height);
                        memset(b + static_cast<size_t>(p->stride) * p->height, 128,
                               static_cast<size_t>(p->stride) * (p->height / 2u));
                        munmap(m, bytes);
                    }
                }
                return 0;
            };
            o.get_latest_hw_meta = [](void *, struct dijun_hw_result_meta *out) {
                if (out) { memset(out, 0, sizeof(*out)); out->valid = 1u; out->exposure_us = 4166u; out->iso_gain = 100u; }
            };
            o.fill_hw_diag = [](void *, struct dijun_os4_hw_diag *out) {
                if (out) memset(out, 0, sizeof(*out));
            };
            o.format_summary = [](void *, char *buf, size_t cap) -> size_t {
                return static_cast<size_t>(snprintf(buf, cap, "t13_mock=1"));
            };
            return o;
        }();
        DijunCamServerCore srv;
        WCHECK(srv.InitAidlBackend(&kT13MockAidlOps, &t13_mock, scratch.c_str(), false) == 0,
               "T13 InitAidlBackend mock ok");
        struct T13SrvArg {
            DijunCamServerCore *srv;
            std::string sock;
            volatile sig_atomic_t stop;
        } sarg{&srv, cam_sock, 0};
        pthread_t srv_th{};
        auto srv_fn = [](void *arg) -> void * {
            auto *sa = static_cast<T13SrvArg *>(arg);
            (void)sa->srv->RunLoop(sa->sock.c_str(), true, &sa->stop);
            return nullptr;
        };
        WCHECK(pthread_create(&srv_th, nullptr, srv_fn, &sarg) == 0, "T13 cam server started");
        struct stat ss{};
        for (int i = 0; i < 100 && stat(cam_sock.c_str(), &ss) != 0; ++i) usleep(5000u);

        DijunCamClientSession cli_sess;
        WCHECK(cli_sess.Connect(cam_sock.c_str()) == 0, "T13 cam client connected");
        struct dijun_cam_acquire_resp aresp{};
        WCHECK(cli_sess.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/4", 4u, &aresp) == 0,
               "T13 AcquireSession(device/4) ok");

        struct dijun_cam_settings hfr_s{};
        hfr_s.operation_mode = OHOS::Camera::OHOS_OP_MODE_HIGH_FRAME_RATE;
        hfr_s.capture_intent = 3u;
        hfr_s.fps_min = 240;
        hfr_s.fps_max = 240;
        hfr_s.hfr_slmt_mode = 3u; /* 240fps + AI 4x SLMT (960fps) */
        hfr_s.master_lens_mm = 50u;
        hfr_s.spatial_dap_vision_mode = 1u;
        hfr_s.ultraraw_mode = 1u;
        hfr_s.wave_c1_ext_flags = 0xFFu;
        WCHECK(cli_sess.UpdateSettings(hfr_s) == 0 &&
                   cli_sess.ConfigureStreams(160u, 120u, 160u, 120u, true, DIJUN_CAM_WIRE_FMT_NV12) == 0,
               "T13 HFR 240fps session configured on DijunCamServerCore");

        MockSurfaceState prev_surf, vid_surf;
        prev_surf.slow_delay_us = 10000u; /* 10ms slow preview must NOT stall high-speed video! */
        prev_surf.backing_fd = make_memfd("t13_prev_surf", 256u * 120u * 3u / 2u, 0u);
        vid_surf.backing_fd = make_memfd("t13_vid_surf", 256u * 120u * 3u / 2u, 0u);
        OHOS::Camera::DijunParcelOps prev_ops = make_surf_ops(&prev_surf);
        OHOS::Camera::DijunParcelOps vid_ops = make_surf_ops(&vid_surf);

        auto prev_st = std::make_shared<OHOS::HDI::Camera::ActiveStreamState>();
        prev_st->streamId = 1;
        prev_st->width = 160;
        prev_st->height = 120;
        prev_st->format = OHOS::Camera::DIJUN_PIXEL_FMT_YCBCR_420_SP;
        prev_st->intent = 0; /* PREVIEW */
        prev_st->producerClient = std::make_shared<OHOS::Camera::DijunBufferProducerClient>();
        prev_st->producerClient->AttachCustomTransport(&prev_surf, &prev_ops);

        auto vid_st = std::make_shared<OHOS::HDI::Camera::ActiveStreamState>();
        vid_st->streamId = 2;
        vid_st->width = 160;
        vid_st->height = 120;
        vid_st->format = OHOS::Camera::DIJUN_PIXEL_FMT_YCBCR_420_SP;
        vid_st->intent = 1; /* VIDEO */
        vid_st->producerClient = std::make_shared<OHOS::Camera::DijunBufferProducerClient>();
        vid_st->producerClient->AttachCustomTransport(&vid_surf, &vid_ops);

        /* Provide a dummy non-null dev_cb vtable so EmitResultBlobSerialized publishes WaveC1ExtStatus */
        struct DummyDevCb : public OHOS::HDI::HdiBase {
            virtual int32_t OnError(int32_t) { return 0; }
            virtual int32_t OnResult(uint64_t, const std::vector<uint8_t> &) { return 0; }
        };
        OHOS::sptr<OHOS::HDI::HdiBase> dev_cb(new DummyDevCb());

        uint32_t z100 = 100u;
        bool dev_closed = false;
        auto *op = new OHOS::HDI::Camera::DijunStreamOperatorImpl(
            &cli_sess, 4u, dev_cb, nullptr, &hfr_s, &z100, &dev_closed);
        OHOS::sptr<OHOS::HDI::HdiBase> op_keep(op);
        op->SetTestSubForWait(prev_st, 1001);
        /* Add video subscription so BOTH preview + video run simultaneously in RunSingleProducerLoop */
        {
            OHOS::HDI::Camera::StreamInfoLite si_v{};
            si_v.streamId_ = 2;
            si_v.width_ = 160;
            si_v.height_ = 120;
            si_v.format_ = OHOS::Camera::DIJUN_PIXEL_FMT_YCBCR_420_SP;
            si_v.intent_ = 1;
            std::vector<OHOS::HDI::Camera::StreamInfoLite> svec;
            svec.push_back(si_v);
            WCHECK(op->CreateStreams(svec) == 0, "T13 CreateStreams(video) ok");
            auto vref = op->FindStreamForTest(2);
            WCHECK(vref != nullptr, "T13 video stream state created");
            if (vref) {
                vref->producerClient = vid_st->producerClient;
            }
            OHOS::HDI::Camera::CaptureInfoLite cinfo{};
            cinfo.streamIds_.push_back(2);
            cinfo.enableShutterCallback_ = false;
            WCHECK(op->Capture(1002, cinfo, true) == 0,
                   "T13 Capture(video, isStreaming=true) launched dual-thread RunSingleProducerLoop");
        }

        /* Run live dual-thread producer loop until >=2 preview & >=12 video/SLMT frames flushed */
        for (int w = 0; w < 120; ++w) {
            if (prev_surf.flushed_frames.load() >= 2u && vid_surf.flushed_frames.load() >= 12u) {
                break;
            }
            usleep(5000u);
        }
        op->ClearStreams();

        struct dijun_dual_dispatcher_stats hstats{};
        uint32_t slmt_ai_frames = 0u;
        op->GetHfrDualStats(&hstats, &slmt_ai_frames);
        WCHECK(prev_surf.flushed_frames.load() >= 2u && hstats.preview_delivered >= 2u,
               "T13 P0-1 async preview thread delivered frames (ZERO black screen!)");
        WCHECK(vid_surf.flushed_frames.load() >= 12u && hstats.video_delivered >= 4u &&
                   hstats.video_dropped_full == 0u,
               "T13 P0-1 high-speed zero-copy video thread delivered frames with zero drops");
        WCHECK(slmt_ai_frames >= 3u,
               "T13 P0-3 SLMT 4x interpolator synthesized AI frames live inside video worker");
        WCHECK(hstats.fds_duped == hstats.fds_closed && hstats.fds_duped > 0u,
               "T13 P0-1 dual-thread dispatcher reclaimed 100% of duped DMA-BUF FDs");

        std::vector<uint8_t> ext_status_blob;
        op->GetLastWaveC1ExtStatus(ext_status_blob);
        std::vector<OHOS::Camera::MetaEntry> ext_entries;
        WCHECK(!ext_status_blob.empty() &&
                   OHOS::Camera::OhosMetadataCodec::DecodeEntries(ext_status_blob, ext_entries),
               "T13 P0-3 EmitResultBlobSerialized published valid WaveC1ExtStatus blob");
        const auto *ai_st_ent = OHOS::Camera::OhosMetadataCodec::FindEntry(
            ext_entries, OHOS::Camera::OHOS_DIJUN_EXT_AI_INTERP_STATUS);
        const auto *nat_fps_ent = OHOS::Camera::OhosMetadataCodec::FindEntry(
            ext_entries, OHOS::Camera::OHOS_DIJUN_EXT_NATIVE_SENSOR_FPS);
        const auto *eff_fps_ent = OHOS::Camera::OhosMetadataCodec::FindEntry(
            ext_entries, OHOS::Camera::OHOS_DIJUN_EXT_EFFECTIVE_OUTPUT_FPS);
        const auto *ml_ent = OHOS::Camera::OhosMetadataCodec::FindEntry(
            ext_entries, OHOS::Camera::OHOS_DIJUN_EXT_MASTER_LENS_MM);
        uint32_t nat_fps_v = 0u, eff_fps_v = 0u;
        int32_t ml_mm_v = 0;
        if (nat_fps_ent && nat_fps_ent->raw.size() >= 4u) memcpy(&nat_fps_v, nat_fps_ent->raw.data(), 4u);
        if (eff_fps_ent && eff_fps_ent->raw.size() >= 4u) memcpy(&eff_fps_v, eff_fps_ent->raw.data(), 4u);
        if (ml_ent && ml_ent->raw.size() >= 4u) memcpy(&ml_mm_v, ml_ent->raw.data(), 4u);
        WCHECK(ai_st_ent != nullptr && !ai_st_ent->raw.empty() && ai_st_ent->raw[0] == 1u &&
                   nat_fps_v == 240u && eff_fps_v == 960u && ml_mm_v == 50,
               "T13 P0-3 WaveC1ExtStatus carries honest ai_interpolated=1, 240->960fps, master_lens=50mm");

        op_keep = nullptr;
        prev_st->producerClient->Reset();
        vid_st->producerClient->Reset();
        (void)cli_sess.ReleaseSession(0);
        cli_sess.Disconnect();
        __atomic_store_n(&sarg.stop, 1, __ATOMIC_RELEASE);
        pthread_join(srv_th, nullptr);
        (void)unlink(cam_sock.c_str());
    }

    const int fd_end = count_open_fds();
    const int fd_delta = (fd_start >= 0 && fd_end >= 0) ? (fd_end - fd_start) : 0;
    printf("WAVE_C1_FULL_ENGINE_SUMMARY pass=%d fail=%d fd_delta=%d\n", g_pass, g_fail, fd_delta);
    return (g_fail == 0 && fd_delta == 0) ? 0 : 1;
}
