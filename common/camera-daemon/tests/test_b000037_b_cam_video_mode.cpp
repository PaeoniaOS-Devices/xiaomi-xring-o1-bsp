// SPDX-License-Identifier: Apache-2.0
/*
 * b000037 Track-B (P0-3): Video mode (mode=2) YCRCB_P010 (2002) full elimination,
 * 4-way capability parity (CameraProfiles.json / 0x30000000 / 0x30000002 / 0x2000003e
 * + ValidateOutputProfile), mode=2 streams=1 malformed storm protection, and valid
 * mode=2 multi-stream (Preview + Video/HiRecorder) frame delivery verification.
 *
 * Designed to pass cleanly under Normal, ASan+UBSan+LSan, and TSan with fail=0, fd_delta=0.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include <atomic>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <vector>

#include "cam_backend_router.h"
#include "cam_client_session.h"
#include "cam_provider_sidecar_ctrl.h"
#include "cam_server_core.h"
#include "cam_wire_protocol.h"
#include "dijun_buffer_producer_ipc.h"
#include "jpeg_encoder.h"
#include "ohos_metadata_codec.h"
#include "os4_aidl_hal_backend.h"
#include "cam_hal_types.h"

#include "dijun_camera_daemon.cpp"

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

using OHOS::sptr;

namespace {

using namespace OHOS::Camera;
using namespace OHOS::HDI;
using namespace OHOS::HDI::Camera;

int g_pass = 0;
int g_fail = 0;

#define TCHECK(cond, msg) do { \
    if (cond) { \
        ++g_pass; \
    } else { \
        ++g_fail; \
        fprintf(stderr, "[FAIL] %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, (msg), errno); \
    } \
} while (0)

constexpr int32_t kExpectedModes21[21] = {
    0, 1, 2, 3, 4, 6, 8, 9, 11, 12, 13,
    14, 15, 16, 17, 18, 19, 20, 21, 23, 24,
};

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

int make_memfd(const char *name, size_t bytes)
{
    int fd = static_cast<int>(syscall(SYS_memfd_create, name ? name : "t37b", MFD_CLOEXEC));
    if (fd < 0) return -1;
    if (ftruncate(fd, static_cast<off_t>(bytes)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

struct dijun_cam_sensor_desc make_sensor_desc(uint32_t sid)
{
    struct dijun_cam_sensor_desc d{};
    d.sensor_id = sid;
    d.facing = (sid == 1u || sid == 5u) ? DIJUN_CAM_FACING_FRONT : DIJUN_CAM_FACING_BACK;
    d.orientation = (d.facing == DIJUN_CAM_FACING_FRONT) ? 270 : 90;
    d.flash_available = (sid == 0u || sid == 4u) ? 1u : 0u;
    if (sid == 1u || sid == 5u) {
        d.active_width = 3264u;
        d.active_height = 2448u;
    } else if (sid == 2u) {
        d.active_width = 4080u;
        d.active_height = 3072u;
    } else {
        d.active_width = 4096u;
        d.active_height = 3072u;
    }
    d.preview_width = 1920u;
    d.preview_height = 1080u;
    return d;
}

std::vector<int32_t> entry_to_i32(const MetaEntry *e)
{
    if (!e || e->data_type != OHOS_META_TYPE_INT32 || e->raw.size() != e->count * 4u) {
        return {};
    }
    std::vector<int32_t> v(e->count);
    if (e->count > 0u) memcpy(v.data(), e->raw.data(), e->count * 4u);
    return v;
}

int32_t meta_fmt_to_fw_fmt(int32_t mf)
{
    switch (mf) {
    case OHOS_META_CAMERA_FORMAT_RGBA_8888:    return 3;
    case OHOS_META_CAMERA_FORMAT_YCRCB_420_SP: return 1003;
    case OHOS_META_CAMERA_FORMAT_YCBCR_420_SP: return 1004;
    case OHOS_META_CAMERA_FORMAT_JPEG:         return 2000;
    case OHOS_META_CAMERA_FORMAT_YCBCR_P010:   return 2001;
    case OHOS_META_CAMERA_FORMAT_YCRCB_P010:   return 2002;
    case OHOS_META_CAMERA_FORMAT_DNG:          return 4;
    case OHOS_META_CAMERA_FORMAT_DNG_XDRAW:    return 5;
    default:                                   return -1;
    }
}

int32_t json_fmt_to_meta(const std::string &f)
{
    if (f == "YUV_420_SP") return OHOS_META_CAMERA_FORMAT_YCRCB_420_SP;
    if (f == "YCBCR_P010") return OHOS_META_CAMERA_FORMAT_YCBCR_P010;
    if (f == "YCRCB_P010") return OHOS_META_CAMERA_FORMAT_YCRCB_P010;
    if (f == "JPEG")       return OHOS_META_CAMERA_FORMAT_JPEG;
    if (f == "DNG")        return OHOS_META_CAMERA_FORMAT_DNG;
    return -1;
}

int32_t mode_name_to_scene_mode(const std::string &mn)
{
    if (mn == "PHOTO" || mn == "SNAPSHOT") return 1;
    if (mn == "VIDEO" || mn == "VIDEO SNAPSHOT") return 2;
    if (mn == "PORTRAIT" || mn == "APERTURE_PHOTO") return 3;
    if (mn == "NIGHT") return 4;
    if (mn == "SLOW-MO") return 6;
    if (mn == "SUPER MACRO" || mn == "SUPER_MACRO_PHOTO") return 8;
    if (mn == "SUPER_MACRO_VIDEO") return 9;
    if (mn == "PRO" || mn == "PRO-RAW" || mn == "PRO-MAXRAW") return 11;
    if (mn == "PRO-VIDEO") return 12;
    if (mn == "HIGH-RES") return 14;
    if (mn == "LIGHT PAINTING") return 17;
    if (mn == "PANORAMA") return 18;
    if (mn == "TIME-LAPSE") return 19;
    if (mn == "APERTURE_VIDEO") return 20;
    if (mn == "STITCHING") return 23;
    if (mn == "CINEMA") return 24;
    return -1;
}

/* ==================== Minimal Strict JSON Parser ==================== */

struct JVal {
    enum Type { J_NULL, J_BOOL, J_NUM, J_STR, J_ARR, J_OBJ } type = J_NULL;
    bool b = false;
    double num = 0.0;
    std::string s;
    std::vector<JVal> arr;
    std::map<std::string, JVal> obj;
    const JVal *get(const std::string &k) const
    {
        if (type != J_OBJ) return nullptr;
        auto it = obj.find(k);
        return (it == obj.end()) ? nullptr : &it->second;
    }
};

struct JParser {
    const std::string &src;
    size_t p = 0u;
    void skip_ws()
    {
        while (p < src.size() && (src[p] == ' ' || src[p] == '\t' || src[p] == '\n' || src[p] == '\r')) ++p;
    }
    std::string parse_str()
    {
        if (p >= src.size() || src[p] != '"') return {};
        ++p;
        std::string out;
        while (p < src.size() && src[p] != '"') {
            if (src[p] == '\\' && p + 1u < src.size()) {
                ++p;
                out.push_back(src[p++]);
            } else {
                out.push_back(src[p++]);
            }
        }
        if (p < src.size() && src[p] == '"') ++p;
        return out;
    }
    bool parse_val(JVal &v)
    {
        skip_ws();
        if (p >= src.size()) return false;
        char c = src[p];
        if (c == '"') {
            v.type = JVal::J_STR;
            v.s = parse_str();
            return true;
        }
        if (c == '{') {
            v.type = JVal::J_OBJ;
            ++p;
            skip_ws();
            if (p < src.size() && src[p] == '}') { ++p; return true; }
            while (p < src.size()) {
                skip_ws();
                if (src[p] != '"') return false;
                std::string k = parse_str();
                skip_ws();
                if (p >= src.size() || src[p] != ':') return false;
                ++p;
                JVal child{};
                if (!parse_val(child)) return false;
                v.obj[k] = std::move(child);
                skip_ws();
                if (p >= src.size()) return false;
                if (src[p] == '}') { ++p; return true; }
                if (src[p] != ',') return false;
                ++p;
            }
            return false;
        }
        if (c == '[') {
            v.type = JVal::J_ARR;
            ++p;
            skip_ws();
            if (p < src.size() && src[p] == ']') { ++p; return true; }
            while (p < src.size()) {
                JVal child{};
                if (!parse_val(child)) return false;
                v.arr.push_back(std::move(child));
                skip_ws();
                if (p >= src.size()) return false;
                if (src[p] == ']') { ++p; return true; }
                if (src[p] != ',') return false;
                ++p;
            }
            return false;
        }
        if (src.compare(p, 4u, "true") == 0) { p += 4u; v.type = JVal::J_BOOL; v.b = true; return true; }
        if (src.compare(p, 5u, "false") == 0) { p += 5u; v.type = JVal::J_BOOL; v.b = false; return true; }
        if (src.compare(p, 4u, "null") == 0) { p += 4u; v.type = JVal::J_NULL; return true; }
        char *ep = nullptr;
        v.num = strtod(src.c_str() + p, &ep);
        if (ep == src.c_str() + p) return false;
        p = static_cast<size_t>(ep - src.c_str());
        v.type = JVal::J_NUM;
        return true;
    }
};

/* ==================== Strict 3-Level / 4-Level + ValidateOutputProfile Sim ==================== */

struct DetailTuple {
    int32_t fmt = 0;
    int32_t w = 0;
    int32_t h = 0;
    int32_t fixed_fps = 0;
    int32_t min_fps = 0;
    int32_t max_fps = 0;
    bool operator==(const DetailTuple &o) const
    {
        return fmt == o.fmt && w == o.w && h == o.h &&
               fixed_fps == o.fixed_fps && min_fps == o.min_fps && max_fps == o.max_fps;
    }
};

struct StreamBlock {
    int32_t stream_type = -1;
    std::vector<DetailTuple> details;
    bool operator==(const StreamBlock &o) const
    {
        return stream_type == o.stream_type && details == o.details;
    }
};

bool parse_stream_blocks_3l(const int32_t *data, size_t start, size_t end_incl,
                            std::vector<StreamBlock> &out, std::string &err)
{
    out.clear();
    size_t st_start = start;
    size_t i = start + 1u;
    while (i <= end_incl) {
        if (data[i] == -1 && data[i - 1u] == -1) {
            if (st_start + 1u >= i) { err = "empty stream"; return false; }
            StreamBlock sb{};
            sb.stream_type = data[st_start];
            if (sb.stream_type < 0 || sb.stream_type > 2) { err = "bad stream_type"; return false; }
            size_t ds = st_start + 1u;
            for (size_t k = ds; k <= i - 1u; ++k) {
                if (data[k] == -1) {
                    if (k < ds + 6u) { err = "detail underflow"; return false; }
                    DetailTuple d{};
                    d.fmt = data[ds + 0u];
                    d.w = data[ds + 1u];
                    d.h = data[ds + 2u];
                    d.fixed_fps = data[ds + 3u];
                    d.min_fps = data[ds + 4u];
                    d.max_fps = data[ds + 5u];
                    if (d.w <= 0 || d.h <= 0 || d.min_fps < 0 || d.max_fps < d.min_fps) {
                        err = "invalid detail values";
                        return false;
                    }
                    sb.details.push_back(d);
                    ds = k + 1u;
                }
            }
            if (ds != i) { err = "unterminated detail"; return false; }
            out.push_back(std::move(sb));
            st_start = i + 1u;
            i = st_start + 1u;
        } else {
            ++i;
        }
    }
    if (st_start != end_incl + 1u) { err = "unterminated stream"; return false; }
    return !out.empty();
}

bool parse_extend_cfgs(const std::vector<int32_t> &arr,
                       std::map<int32_t, std::vector<StreamBlock>> &out,
                       std::string &err)
{
    out.clear();
    size_t ms = 0u;
    size_t i = 0u;
    while (i + 2u < arr.size()) {
        if (arr[i] == -1 && arr[i + 1u] == -1 && arr[i + 2u] == -1) {
            if (i <= ms) { err = "empty mode in 0x30000002"; return false; }
            int32_t mode_id = arr[ms];
            std::vector<StreamBlock> sbs;
            if (!parse_stream_blocks_3l(arr.data(), ms + 1u, i + 1u, sbs, err)) return false;
            out[mode_id] = std::move(sbs);
            ms = i + 3u;
            i = ms;
        } else {
            ++i;
        }
    }
    if (ms != arr.size()) { err = "trailing bytes in 0x30000002"; return false; }
    return !out.empty();
}

bool parse_profile_level(const std::vector<int32_t> &arr,
                         std::map<int32_t, std::vector<StreamBlock>> &out,
                         std::string &err)
{
    out.clear();
    size_t ms = 0u;
    size_t i = 0u;
    while (i + 3u < arr.size()) {
        if (arr[i] == -1 && arr[i + 1u] == -1 && arr[i + 2u] == -1 && arr[i + 3u] == -1) {
            if (i <= ms + 1u) { err = "empty mode/spec in 0x2000003e"; return false; }
            int32_t mode_id = arr[ms];
            int32_t spec_id = arr[ms + 1u];
            if (spec_id != 0) { err = "unexpected spec_id"; return false; }
            std::vector<StreamBlock> sbs;
            if (!parse_stream_blocks_3l(arr.data(), ms + 2u, i + 1u, sbs, err)) return false;
            out[mode_id] = std::move(sbs);
            ms = i + 4u;
            i = ms;
        } else {
            ++i;
        }
    }
    if (ms != arr.size()) { err = "trailing bytes in 0x2000003e"; return false; }
    return !out.empty();
}

struct FwProfile {
    int32_t fw_fmt = 0;
    int32_t w = 0;
    int32_t h = 0;
    int32_t min_fps = 0;
    int32_t max_fps = 0;
};

struct FrameworkValidator {
    std::map<int32_t, std::vector<FwProfile>> preview;
    std::map<int32_t, std::vector<FwProfile>> photo;
    std::map<int32_t, std::vector<FwProfile>> video;

    void LoadFromParsedProfileLevel(const std::map<int32_t, std::vector<StreamBlock>> &pl)
    {
        preview.clear();
        photo.clear();
        video.clear();
        for (const auto &kv : pl) {
            const int32_t m = kv.first;
            for (const auto &sb : kv.second) {
                for (const auto &d : sb.details) {
                    FwProfile fp{meta_fmt_to_fw_fmt(d.fmt), d.w, d.h, d.min_fps, d.max_fps};
                    if (sb.stream_type == 0) preview[m].push_back(fp);
                    else if (sb.stream_type == 1) video[m].push_back(fp);
                    else if (sb.stream_type == 2) photo[m].push_back(fp);
                }
            }
        }
    }

    /* Binary-faithful CaptureSession::ValidateOutputProfile (@ 0x23dac4) */
    bool ValidateOutputProfile(int32_t mode, int32_t output_type, int32_t fw_fmt, int32_t w, int32_t h) const
    {
        const std::map<int32_t, std::vector<FwProfile>> *tbl = nullptr;
        if (output_type == 0) tbl = &preview;
        else if (output_type == 1) tbl = &photo;
        else if (output_type == 2) tbl = &video;
        else return false;
        auto it = tbl->find(mode);
        if (it == tbl->end()) return false;
        for (const auto &p : it->second) {
            if (p.fw_fmt == fw_fmt && p.w == w && p.h == h) return true;
        }
        return false;
    }

    /* CameraOutputCapability::IsMatchVideoProfiles (@ 0x1cd1e8) */
    bool IsMatchVideoProfile(int32_t mode, int32_t fw_fmt, int32_t w, int32_t h, int32_t fps_req) const
    {
        auto it = video.find(mode);
        if (it == video.end()) return false;
        for (const auto &p : it->second) {
            if (p.fw_fmt == fw_fmt && p.w == w && p.h == h &&
                p.min_fps <= fps_req && p.max_fps >= fps_req) {
                return true;
            }
        }
        return false;
    }

    bool IsMatchVideoProfileExactRange(int32_t mode, int32_t fw_fmt, int32_t w, int32_t h,
                                       int32_t min_fps, int32_t max_fps) const
    {
        auto it = video.find(mode);
        if (it == video.end()) return false;
        for (const auto &p : it->second) {
            if (p.fw_fmt == fw_fmt && p.w == w && p.h == h &&
                p.min_fps == min_fps && p.max_fps == max_fps) {
                return true;
            }
        }
        return false;
    }
};

/* ==================== T1..T3: 4-Way P010 Elimination & ValidateOutputProfile ==================== */

bool load_json_file(const std::string &path, std::string &raw, JVal &root)
{
    std::ifstream ifs(path);
    if (!ifs.good()) return false;
    std::ostringstream oss;
    oss << ifs.rdbuf();
    raw = oss.str();
    JParser jp{raw, 0u};
    return jp.parse_val(root) && root.type == JVal::J_OBJ;
}

void run_t1_t2_t3_profiles_and_validation(const std::string &prof_path)
{
    printf("=== [T1] CameraProfiles.json Phase-1 SDR 8-bit & Zero P010 / 2002 Residue ===\n");
    std::string raw;
    JVal root;
    TCHECK(load_json_file(prof_path, raw, root), "T1 load CameraProfiles.json ok");
    if (root.type != JVal::J_OBJ) return;
    TCHECK(raw.find("P010") == std::string::npos, "T1 CameraProfiles.json has 0 P010");
    TCHECK(raw.find("YCRCB_P010") == std::string::npos, "T1 CameraProfiles.json has 0 YCRCB_P010");
    TCHECK(raw.find("YCBCR_P010") == std::string::npos, "T1 CameraProfiles.json has 0 YCBCR_P010");
    TCHECK(raw.find("2002") == std::string::npos, "T1 CameraProfiles.json has 0 2002");
    const JVal *meta = root.get("metadata");
    TCHECK(meta && meta->type == JVal::J_OBJ, "T1 CameraProfiles.json metadata present");
    if (meta && meta->type == JVal::J_OBJ) {
        const JVal *hv = meta->get("isSupportHDRVividFunction");
        const JVal *hv60 = meta->get("is60fpsSupportHdrVivid");
        const JVal *hvst = meta->get("isSupportedStabilizationWithHDRVivid");
        const JVal *hvbr = meta->get("isSupportedHDRBrightness");
        TCHECK(hv && hv->type == JVal::J_BOOL && !hv->b &&
               hv60 && hv60->type == JVal::J_BOOL && !hv60->b &&
               hvst && hvst->type == JVal::J_BOOL && !hvst->b &&
               hvbr && hvbr->type == JVal::J_BOOL && !hvbr->b,
               "T1 b000046 P0-NEW-1 aligns CameraProfiles.json HDR Vivid flags to false with enable_hdr_vivid_p010=false");
    }

    printf("=== [T2] 6 Sensors x 21 Modes 0x30000000 / 0x30000002 / 0x2000003e Parity & 2400x1080 ===\n");
    std::map<uint32_t, FrameworkValidator> validators;
    for (uint32_t sid = 0u; sid < 6u; ++sid) {
        const bool is_front = (sid == 1u || sid == 5u);
        std::vector<uint8_t> blob;
        OhosMetadataCodec::BuildCameraAbility(make_sensor_desc(sid), blob);
        TCHECK(!blob.empty() && blob.size() < OhosMetadataCodec::kCameraAbilitySoftBudgetBytes,
               "T2 BuildCameraAbility fits within 58,000 B soft budget");
        std::vector<MetaEntry> ents;
        TCHECK(OhosMetadataCodec::DecodeEntries(blob, ents), "T2 DecodeEntries ok");

        const auto sc_v = entry_to_i32(OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_STREAM_AVAILABLE_BASIC_CONFIGS));
        const auto ext_v = entry_to_i32(OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_STREAM_AVAILABLE_EXTEND_CONFIGURATIONS));
        const auto pl_v = entry_to_i32(OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_AVAILABLE_PROFILE_LEVEL));
        TCHECK(!sc_v.empty() && (sc_v.size() % 3u) == 0u, "T2 0x30000000 triplet array valid");

        std::set<std::tuple<int32_t, int32_t, int32_t>> sc_set;
        int sc_ycrcb_p010 = 0;
        int sc_ycbcr_p010 = 0;
        int sc_dng = 0;
        for (size_t i = 0u; i + 2u < sc_v.size(); i += 3u) {
            const int32_t fmt = sc_v[i];
            const int32_t w = sc_v[i + 1u];
            const int32_t h = sc_v[i + 2u];
            if (fmt == OHOS_META_CAMERA_FORMAT_YCRCB_P010 || meta_fmt_to_fw_fmt(fmt) == 2002) ++sc_ycrcb_p010;
            if (fmt == OHOS_META_CAMERA_FORMAT_YCBCR_P010) ++sc_ycbcr_p010;
            if (fmt == OHOS_META_CAMERA_FORMAT_DNG) ++sc_dng;
            sc_set.insert({fmt, w, h});
        }
        TCHECK(sc_ycrcb_p010 == 0 && sc_ycbcr_p010 == 0,
               "T2 Phase-1 SDR 0x30000000 has 0 YCRCB_P010 & 0 YCBCR_P010");
        if (is_front) {
            TCHECK(sc_dng == 0, "T2 front 0x30000000 has 0 DNG");
        } else {
            TCHECK(sc_set.count({OHOS_META_CAMERA_FORMAT_YCRCB_420_SP, 2400, 1080}) == 1u &&
                   sc_set.count({OHOS_META_CAMERA_FORMAT_YCBCR_420_SP, 2400, 1080}) == 1u &&
                   sc_set.count({OHOS_META_CAMERA_FORMAT_YCRCB_420_SP, 3840, 2160}) == 1u &&
                   sc_set.count({OHOS_META_CAMERA_FORMAT_YCBCR_420_SP, 3840, 2160}) == 1u,
                   "T2 rear 0x30000000 covers SDR NV21+NV12 2400x1080 & 3840x2160");
        }

        std::map<int32_t, std::vector<StreamBlock>> ext_map, pl_map;
        std::string err;
        TCHECK(parse_extend_cfgs(ext_v, ext_map, err), "T2 parse 0x30000002 ok");
        TCHECK(parse_profile_level(pl_v, pl_map, err), "T2 parse 0x2000003e ok");
        TCHECK(ext_map == pl_map, "T2 0x30000002 == 0x2000003e exact mirror parity");
        TCHECK(pl_map.size() == 21u, "T2 all 21 modes present in 0x2000003e");

        int pl_ycrcb_p010 = 0;
        int missing_in_sc = 0;
        for (int32_t m : kExpectedModes21) {
            TCHECK(pl_map.count(m) == 1u, "T2 expected mode present");
            for (const auto &sb : pl_map[m]) {
                for (const auto &d : sb.details) {
                    if (d.fmt == OHOS_META_CAMERA_FORMAT_YCRCB_P010 || meta_fmt_to_fw_fmt(d.fmt) == 2002) {
                        ++pl_ycrcb_p010;
                    }
                    if (is_front) {
                        TCHECK(d.fmt != OHOS_META_CAMERA_FORMAT_YCBCR_P010 &&
                               d.fmt != OHOS_META_CAMERA_FORMAT_DNG,
                               "T2 front 0x2000003e has 0 P010 & 0 DNG");
                    }
                    if (sc_set.count({d.fmt, d.w, d.h}) == 0u) {
                        fprintf(stderr, "  MISSING in 0x30000000: sid=%u mode=%d stype=%d fmt=%d %dx%d\n",
                                sid, m, sb.stream_type, d.fmt, d.w, d.h);
                        ++missing_in_sc;
                    }
                }
            }
        }
        TCHECK(pl_ycrcb_p010 == 0, "T2 0x2000003e / 0x30000002 has 0 YCRCB_P010 / 2002");
        TCHECK(missing_in_sc == 0, "T2 every (fmt,w,h) in 0x2000003e is strictly present in 0x30000000");

        FrameworkValidator fv;
        fv.LoadFromParsedProfileLevel(pl_map);
        /* Negative check: ValidateOutputProfile MUST reject FW 2001 & 2002 (P010) in Phase-1 SDR */
        int rej_p010_hits = 0;
        for (int32_t m : kExpectedModes21) {
            if (fv.ValidateOutputProfile(m, 0, 2002, 1920, 1080) ||
                fv.ValidateOutputProfile(m, 2, 2002, 1920, 1080) ||
                fv.ValidateOutputProfile(m, 2, 2002, 3840, 2160) ||
                fv.ValidateOutputProfile(m, 0, 2002, 2400, 1080) ||
                fv.ValidateOutputProfile(m, 0, 2001, 1920, 1080) ||
                fv.ValidateOutputProfile(m, 2, 2001, 1920, 1080) ||
                fv.ValidateOutputProfile(m, 2, 2001, 3840, 2160) ||
                fv.ValidateOutputProfile(m, 0, 2001, 2400, 1080)) {
                ++rej_p010_hits;
            }
        }
        TCHECK(rej_p010_hits == 0, "T2 ValidateOutputProfile rejects FW 2001 & 2002 on all 21 modes (Phase-1 SDR)");

        if (!is_front) {
            const std::vector<std::pair<int32_t, int32_t>> kRearFps = {
                {15, 30}, {24, 24}, {30, 30}, {15, 60}, {30, 60}, {60, 60}
            };
            const std::vector<std::pair<int32_t, int32_t>> kRearRes = {
                {1280, 720}, {1920, 1080}, {2336, 1080}, {2400, 1080}, {3840, 2160}
            };
            for (auto [pw, ph] : kRearRes) {
                if (pw < 3840) {
                    TCHECK(fv.ValidateOutputProfile(2, 0, 1003, pw, ph) &&
                           fv.ValidateOutputProfile(2, 0, 1004, pw, ph),
                           "T2 rear mode=2 Preview accepts SDR NV21/NV12");
                }
                for (int32_t fw_fmt : {1003, 1004}) {
                    TCHECK(fv.ValidateOutputProfile(2, 2, fw_fmt, pw, ph),
                           "T2 rear mode=2 Video accepts SDR NV21/NV12");
                    for (auto [fmin, fmax] : kRearFps) {
                        TCHECK(fv.IsMatchVideoProfileExactRange(2, fw_fmt, pw, ph, fmin, fmax) &&
                               fv.IsMatchVideoProfile(2, fw_fmt, pw, ph, fmax),
                               "T2 rear mode=2 Video exact fpsRange coverage");
                    }
                }
            }
            /* Exact Camera.hap video snapshot request combo */
            TCHECK(fv.ValidateOutputProfile(2, 1, 2000, 4096, 1888),
                   "T2 rear mode=2 PhotoOutput 4096x1888 JPEG accepted");
            if (sid == 2u) {
                TCHECK(!fv.IsMatchVideoProfile(2, 1003, 3840, 2160, 120) &&
                       !fv.IsMatchVideoProfile(2, 1004, 3840, 2160, 120),
                       "T2 UW S5KJN1 (sid=2) strictly avoids 4K120");
            } else {
                TCHECK(fv.IsMatchVideoProfileExactRange(2, 1003, 3840, 2160, 30, 120) &&
                       fv.IsMatchVideoProfileExactRange(2, 1003, 3840, 2160, 120, 120) &&
                       fv.IsMatchVideoProfileExactRange(2, 1004, 3840, 2160, 30, 120) &&
                       fv.IsMatchVideoProfileExactRange(2, 1004, 3840, 2160, 120, 120),
                       "T2 rear Main/5x Tele (sid!=2) supports unlimited 4K120");
            }
        } else {
            const std::vector<std::pair<int32_t, int32_t>> kFrontFps = {
                {15, 30}, {30, 30}, {30, 60}, {60, 60}
            };
            const std::vector<std::pair<int32_t, int32_t>> kFrontRes = {
                {1280, 720}, {1920, 1080}, {2336, 1080}, {2400, 1080}, {3840, 2160}
            };
            for (auto [pw, ph] : kFrontRes) {
                for (int32_t fw_fmt : {1003, 1004}) {
                    TCHECK(fv.ValidateOutputProfile(2, 2, fw_fmt, pw, ph),
                           "T2 front mode=2 Video accepts SDR NV21/NV12");
                    for (auto [fmin, fmax] : kFrontFps) {
                        TCHECK(fv.IsMatchVideoProfileExactRange(2, fw_fmt, pw, ph, fmin, fmax),
                               "T2 front mode=2 Video exact fpsRange coverage");
                    }
                }
            }
        }
        printf("  [T2] device/%u: blob=%zu B (headroom=%zu B) sc=%zu modes=21 ycrcb_p010=0 missing_in_sc=%d\n",
               sid, blob.size(),
               static_cast<size_t>(OhosMetadataCodec::kCameraAbilitySoftBudgetBytes) - blob.size(),
               sc_set.size(), missing_in_sc);
        validators[sid] = std::move(fv);
    }

    printf("=== [T3] End-to-End CameraProfiles.json x All 21 Modes ValidateOutputProfile Matrix ===\n");
    const JVal *caps = root.get("cameraCapability");
    TCHECK(caps && caps->type == JVal::J_ARR && caps->arr.size() >= 2u, "T3 cameraCapability valid");
    size_t total_tuples = 0u;
    size_t total_misses = 0u;
    std::set<int32_t> modes_covered_rear, modes_covered_front;

    if (caps && caps->type == JVal::J_ARR) {
        for (const auto &cc : caps->arr) {
            const int cam_type = static_cast<int>(cc.get("cameraType")->num);
            const bool is_front = (cam_type == 2);
            const std::vector<uint32_t> sids = is_front ? std::vector<uint32_t>{1u, 5u}
                                                        : std::vector<uint32_t>{0u, 2u, 3u, 4u};
            const JVal &td = cc.get("cameraTypeData")->arr[0];
            const JVal *def = td.get("defaultData");
            TCHECK(def != nullptr, "T3 defaultData present");
            if (!def) continue;

            std::vector<std::pair<std::string, const JVal *>> checks;
            checks.push_back({"VIDEO", def});
            if (!is_front) {
                checks.push_back({"CINEMA", def});
                checks.push_back({"PRO-VIDEO", def});
            }
            const JVal *fsd = td.get("foldStateData");
            if (fsd && fsd->type == JVal::J_ARR) {
                for (const auto &fs : fsd->arr) {
                    checks.push_back({fs.get("modeName")->s, fs.get("modeData")});
                }
            }

            for (const auto &kv : checks) {
                const std::string &mn = kv.first;
                const JVal *md = kv.second;
                const int32_t sm = mode_name_to_scene_mode(mn);
                TCHECK(sm >= 0, "T3 known modeName");
                if (sm < 0) continue;
                if (is_front) modes_covered_front.insert(sm);
                else modes_covered_rear.insert(sm);

                if (mn == "SLOW-MO") {
                    const JVal *vpp = md->get("videoPreviewProfiles");
                    TCHECK(vpp && vpp->type == JVal::J_ARR && !vpp->arr.empty(), "T3 SLOW-MO explicit videoPreviewProfiles");
                    if (vpp && vpp->type == JVal::J_ARR) {
                        for (const auto &it : vpp->arr) {
                            const JVal *fmts = it.get("format");
                            TCHECK(fmts && fmts->arr.size() == 1u && fmts->arr[0].s == "YUV_420_SP",
                                   "T3 SLOW-MO preview SDR-only");
                        }
                    }
                }

                auto check_list = [&](const char *key, int32_t output_type, bool allow_inherit) {
                    const JVal *arr = md->get(key);
                    if ((!arr || arr->arr.empty()) && allow_inherit) arr = def->get(key);
                    if (!arr || arr->type != JVal::J_ARR) return;
                    for (const auto &item : arr->arr) {
                        const int32_t w = static_cast<int32_t>(item.get("profileWidth")->num);
                        const int32_t h = static_cast<int32_t>(item.get("profileHeight")->num);
                        const JVal *fmts = item.get("format");
                        const JVal *fpsa = item.get("frameRateArray");
                        if (!fmts || fmts->type != JVal::J_ARR) continue;
                        for (const auto &fj : fmts->arr) {
                            const int32_t mfmt = json_fmt_to_meta(fj.s);
                            const int32_t fw_fmt = meta_fmt_to_fw_fmt(mfmt);
                            TCHECK(fw_fmt > 0 && fw_fmt != 2002, "T3 profile format valid and != 2002");
                            if (mn == "CINEMA" && w >= 7680) continue;
                            for (uint32_t sid : sids) {
                                if (sid == 2u && w >= 7680 && output_type == 2) continue; /* UW has no 8K */
                                if ((sid == 3u || sid == 4u) && w == 8160 && h == 6144 && output_type == 1) continue; /* 8160x6144 is UW S5KJN1 only (sid 0/2) */
                                const auto &fv = validators[sid];
                                if (!fv.ValidateOutputProfile(sm, output_type, fw_fmt, w, h)) {
                                    fprintf(stderr, "  T3 MISS sid=%u mode=%s(%d) key=%s fw_fmt=%d %dx%d\n",
                                            sid, mn.c_str(), sm, key, fw_fmt, w, h);
                                    ++total_misses;
                                }
                                if (output_type == 2 && fpsa && fpsa->type == JVal::J_ARR) {
                                    for (const auto &fr : fpsa->arr) {
                                        const int32_t fps = static_cast<int32_t>(fr.num);
                                        if (mn == "CINEMA" && fps > 30) continue;
                                        if (sid == 2u && w >= 3840 && fps > 60) continue; /* UW S5KJN1 avoids 4K120 */
                                        if (!fv.IsMatchVideoProfile(sm, fw_fmt, w, h, fps)) {
                                            fprintf(stderr, "  T3 FPS MISS sid=%u mode=%s(%d) fw_fmt=%d %dx%d@%d\n",
                                                    sid, mn.c_str(), sm, fw_fmt, w, h, fps);
                                            ++total_misses;
                                        }
                                        ++total_tuples;
                                    }
                                } else {
                                    ++total_tuples;
                                }
                            }
                        }
                    }
                };

                const bool is_vid_mode = (mn == "VIDEO" || mn == "CINEMA" || mn == "PRO-VIDEO" ||
                                          mn == "SLOW-MO" || mn == "TIME-LAPSE" || mn == "APERTURE_VIDEO" ||
                                          mn == "SUPER_MACRO_VIDEO");
                if (is_vid_mode) {
                    check_list("videoPreviewProfiles", 0, true);
                    check_list("videoProfiles", 2, true);
                    if (md->get("photoProfiles")) check_list("photoProfiles", 1, false);
                } else {
                    check_list("photoPreviewProfiles", 0, true);
                    check_list("photoProfiles", 1, true);
                }
            }
        }
    }
    /* Ensure every single one of the 21 modes across all 6 sensors has valid preview + photo entries */
    for (uint32_t sid = 0u; sid < 6u; ++sid) {
        const auto &fv = validators[sid];
        for (int32_t m : kExpectedModes21) {
            TCHECK(!fv.preview.at(m).empty() && !fv.photo.at(m).empty(),
                   "T3 every one of 21 modes has non-empty preview+photo");
        }
    }
    /* b000040 Q5-2 removed crashing 2336x1080 full-aspect video entries from CameraProfiles.json
     * (rear+front defaultData/TIME-LAPSE/APERTURE_VIDEO/SUPER_MACRO_VIDEO), bringing total
     * validated tuples from 824 to 774 with 0 misses across all 6 sensors x 21 modes. */
    TCHECK(total_misses == 0u && total_tuples >= 750u,
           "T3 100% CameraProfiles.json tuples pass ValidateOutputProfile across all 6 sensors");
    printf("  [T3] validated=%zu tuples across 6 sensors x 21 modes (rear_json=%zu front_json=%zu) misses=%zu\n",
           total_tuples, modes_covered_rear.size(), modes_covered_front.size(), total_misses);
}

/* ==================== Mock AIDL Peer & Parcel Sink for T4 / T5 ==================== */

bool read_iface_token(struct dijun_aidl_parcel_buf *p, char *out, size_t cap)
{
    uint32_t u0 = 0u, u1 = 0u, u2 = 0u;
    return dijun_aidl_parcel_read_u32(p, &u0) &&
           dijun_aidl_parcel_read_u32(p, &u1) &&
           dijun_aidl_parcel_read_u32(p, &u2) &&
           dijun_aidl_parcel_read_string16(p, out, cap);
}

void write_camera_meta_parcelable(struct dijun_aidl_parcel_buf *p, const uint8_t *blob, size_t len)
{
    size_t sp = 0u;
    dijun_aidl_parcel_begin_parcelable(p, &sp);
    dijun_aidl_parcel_write_byte_array(p, blob, len);
    dijun_aidl_parcel_end_parcelable(p, sp);
}

struct AllocMem {
    int dmabuf_fd = -1;
    int attr_fd = -1;
    uint32_t w = 0u, h = 0u, stride = 0u, byte_size = 0u;
    int32_t fmt = 0;
};

struct TrackBMockPeer {
    static constexpr uint32_t kSdkEnabledTag = 0x80090001u;
    Os4AidlHalBackend *backend = nullptr;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;

    bool expose_sdk_vtag = false;
    bool inject_configure_eio = false;
    bool inject_configure_epipe = false;
    bool async_video_pipe = false;
    uint32_t async_frame_interval_ms = 0u;
    uint32_t inflight_sid2_now = 0u;
    uint32_t inflight_sid2_peak = 0u;
    bool async_stop = false;
    bool async_thr_started = false;
    pthread_t async_thr{};
    pthread_cond_t async_cv = PTHREAD_COND_INITIALIZER;
    struct QueuedAsyncReq {
        int32_t fn = 0;
        int32_t sid = 0;
        int64_t bid = 0LL;
        uint64_t due_ns = 0ULL;
    };
    std::vector<QueuedAsyncReq> async_q;
    uint64_t last_due_ns = 0ULL;
    uint32_t forbid_0x9002_p010_hits = 0u;
    uint32_t configure_calls = 0u;
    uint32_t proc_req_calls = 0u;
    uint32_t proc_req_sid1_calls = 0u;
    uint32_t proc_req_sid2_calls = 0u;
    uint32_t still_req_calls = 0u;
    int32_t last_op_mode = -1;
    bool last_sess_had_sdk_enabled = false;
    uint8_t last_sess_sdk_enabled_val = 0u;
    bool last_req_had_sdk_enabled = false;
    uint8_t last_req_sdk_enabled_val = 0u;
    std::vector<int32_t> last_cfg_sids;
    std::vector<int32_t> last_cfg_fmts;
    std::vector<int32_t> last_cfg_ds;
    std::vector<AllocMem> allocs;
    std::unordered_map<int64_t, size_t> bid_to_alloc;

    static uint64_t MonoNsNow()
    {
        struct timespec ts{};
        clock_gettime(CLOCK_MONOTONIC, &ts);
        return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec);
    }

    static void *AsyncDeliverEntry(void *arg)
    {
        auto *m = static_cast<TrackBMockPeer *>(arg);
        for (;;) {
            QueuedAsyncReq q{};
            pthread_mutex_lock(&m->mu);
            while (m->async_q.empty() && !m->async_stop) {
                pthread_cond_wait(&m->async_cv, &m->mu);
            }
            if (m->async_q.empty() && m->async_stop) {
                pthread_mutex_unlock(&m->mu);
                break;
            }
            q = m->async_q.front();
            m->async_q.erase(m->async_q.begin());
            pthread_mutex_unlock(&m->mu);

            while (MonoNsNow() < q.due_ns) {
                uint64_t rem = q.due_ns - MonoNsNow();
                if (rem > 20000000ULL) rem = 20000000ULL;
                struct timespec nap{0, static_cast<long>(rem)};
                nanosleep(&nap, nullptr);
            }
            m->FillFrameAndDeliver(q.fn, q.sid, q.bid);
            pthread_mutex_lock(&m->mu);
            if (q.sid == DIJUN_AIDL_STREAM_VIDEO && m->inflight_sid2_now > 0u) {
                --m->inflight_sid2_now;
            }
            pthread_mutex_unlock(&m->mu);
        }
        return nullptr;
    }

    void StartAsyncVideoWorker(uint32_t interval_ms)
    {
        pthread_mutex_lock(&mu);
        async_video_pipe = true;
        async_frame_interval_ms = interval_ms;
        async_stop = false;
        inflight_sid2_now = 0u;
        inflight_sid2_peak = 0u;
        last_due_ns = 0ULL;
        const bool start_it = !async_thr_started;
        if (start_it) async_thr_started = true;
        pthread_mutex_unlock(&mu);
        if (start_it) {
            pthread_create(&async_thr, nullptr, &TrackBMockPeer::AsyncDeliverEntry, this);
        }
    }

    void StopAsyncVideoWorker()
    {
        pthread_mutex_lock(&mu);
        const bool need_join = async_thr_started;
        async_stop = true;
        async_video_pipe = false;
        pthread_cond_broadcast(&async_cv);
        pthread_mutex_unlock(&mu);
        if (need_join) {
            pthread_join(async_thr, nullptr);
            pthread_mutex_lock(&mu);
            async_thr_started = false;
            async_q.clear();
            pthread_mutex_unlock(&mu);
        }
    }

    void Cleanup()
    {
        StopAsyncVideoWorker();
        pthread_mutex_lock(&mu);
        for (auto &a : allocs) {
            if (a.dmabuf_fd >= 0) close(a.dmabuf_fd);
            if (a.attr_fd >= 0) close(a.attr_fd);
        }
        allocs.clear();
        bid_to_alloc.clear();
        pthread_mutex_unlock(&mu);
    }

    int64_t RequestOneHbmBufferFromClient(int32_t stream_id, size_t *out_idx)
    {
        if (out_idx) *out_idx = SIZE_MAX;
        if (!backend) return 0LL;
        uint8_t qbuf[256]{}, rbuf[4096]{};
        struct dijun_aidl_parcel_buf qp{}, rp{};
        dijun_aidl_parcel_init(&qp, qbuf, sizeof(qbuf));
        dijun_aidl_parcel_init(&rp, rbuf, sizeof(rbuf));
        dijun_aidl_parcel_write_interface_token(&qp, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
        dijun_aidl_parcel_write_i32(&qp, 1);
        dijun_aidl_parcel_write_i32(&qp, 1);
        size_t sp = 0u;
        dijun_aidl_parcel_begin_parcelable(&qp, &sp);
        dijun_aidl_parcel_write_i32(&qp, stream_id);
        dijun_aidl_parcel_write_i32(&qp, 1);
        dijun_aidl_parcel_end_parcelable(&qp, sp);
        dijun_aidl_parcel_write_i32(&qp, 1);
        if (backend->HandleCallbackTransactionForTarget(
                DIJUN_AIDL_LOCAL_DEV_CB_PTR, DIJUN_AIDL_TX_CB_REQ_BUFFERS, &qp, &rp) != 0) {
            return 0LL;
        }
        int32_t exc = 0, serr = 0, st = 0, nret = 0, nn = 0;
        if (!dijun_aidl_parcel_read_status_header(&rp, &exc, &serr) || exc != 0) return 0LL;
        if (!dijun_aidl_parcel_read_i32(&rp, &st) || st != 0) return 0LL;
        if (!dijun_aidl_parcel_read_i32(&rp, &nret) || nret < 1) return 0LL;
        if (!dijun_aidl_parcel_read_i32(&rp, &nn) || nn == 0) return 0LL;
        size_t rend = 0u;
        dijun_aidl_parcel_begin_read_parcelable(&rp, &rend);
        int32_t rsid = 0, unn = 0, utag = 0, bcnt = 0, bnn = 0;
        dijun_aidl_parcel_read_i32(&rp, &rsid);
        dijun_aidl_parcel_read_i32(&rp, &unn);
        dijun_aidl_parcel_read_i32(&rp, &utag);
        if (utag != 1) return 0LL;
        dijun_aidl_parcel_read_i32(&rp, &bcnt);
        if (bcnt < 1) return 0LL;
        dijun_aidl_parcel_read_i32(&rp, &bnn);
        size_t bend = 0u;
        dijun_aidl_parcel_begin_read_parcelable(&rp, &bend);
        int32_t bsid = 0;
        int64_t bid = 0LL;
        dijun_aidl_parcel_read_i32(&rp, &bsid);
        dijun_aidl_parcel_read_i64(&rp, &bid);
        int32_t nh_nn = 0;
        dijun_aidl_parcel_read_i32(&rp, &nh_nn);
        int fds[4]{-1, -1, -1, -1};
        size_t fcnt = 0u;
        int32_t ints[64]{};
        size_t icnt = 0u;
        if (nh_nn) {
            dijun_aidl_parcel_read_native_handle(&rp, fds, 4u, &fcnt, ints, 64u, &icnt);
        }
        dijun_aidl_parcel_end_read_parcelable(&rp, bend);
        dijun_aidl_parcel_end_read_parcelable(&rp, rend);

        pthread_mutex_lock(&mu);
        if (fcnt > 0u && fds[0] >= 0) {
            struct stat st0{};
            if (fstat(fds[0], &st0) == 0) {
                for (size_t i = 0u; i < allocs.size(); ++i) {
                    struct stat st1{};
                    if (allocs[i].dmabuf_fd >= 0 && fstat(allocs[i].dmabuf_fd, &st1) == 0 &&
                        st1.st_ino == st0.st_ino && st1.st_dev == st0.st_dev) {
                        bid_to_alloc[bid] = i;
                        break;
                    }
                }
            }
        }
        auto it = bid_to_alloc.find(bid);
        if (it != bid_to_alloc.end() && out_idx) *out_idx = it->second;
        pthread_mutex_unlock(&mu);
        return bid;
    }

    void FillFrameAndDeliver(int32_t fn, int32_t stream_id, int64_t bid)
    {
        if (!backend) return;
        AllocMem am{};
        bool have = false;
        pthread_mutex_lock(&mu);
        auto it = bid_to_alloc.find(bid);
        if (it != bid_to_alloc.end() && it->second < allocs.size()) {
            am = allocs[it->second];
            have = true;
        }
        pthread_mutex_unlock(&mu);
        if (have && am.dmabuf_fd >= 0 && am.byte_size > 0u) {
            void *mp = mmap(nullptr, am.byte_size, PROT_READ | PROT_WRITE, MAP_SHARED, am.dmabuf_fd, 0);
            if (mp != MAP_FAILED) {
                auto *b = static_cast<uint8_t *>(mp);
                if (am.fmt == DIJUN_HAL_PIXEL_FMT_BLOB) {
                    const uint32_t jw = 160u, jh = 120u, js = 256u;
                    std::vector<uint8_t> nv(js * (jh + jh / 2u), 128u);
                    for (uint32_t y = 0u; y < jh; ++y) {
                        for (uint32_t x = 0u; x < jw; ++x) nv[y * js + x] = static_cast<uint8_t>(40u + ((x + y) & 0x7Fu));
                    }
                    std::vector<uint8_t> jpg(am.byte_size > 16u ? am.byte_size - 16u : 0u);
                    size_t jsz_out = 0u;
                    if (!jpg.empty() &&
                        dijun_nv12_encode_jpeg_with_exif(nv.data(), jw, jh, js, 90u, nullptr, jpg.data(), jpg.size(), &jsz_out) == 0 &&
                        jsz_out > 0u && jsz_out + 8u <= am.byte_size) {
                        memcpy(b, jpg.data(), jsz_out);
                        uint16_t bid_tag = DIJUN_CAMERA3_JPEG_BLOB_ID;
                        uint16_t pad = 0u;
                        uint32_t jsz = static_cast<uint32_t>(jsz_out);
                        memcpy(b + am.byte_size - 8u, &bid_tag, 2u);
                        memcpy(b + am.byte_size - 6u, &pad, 2u);
                        memcpy(b + am.byte_size - 4u, &jsz, 4u);
                    }
                } else if (am.fmt == DIJUN_HAL_PIXEL_FMT_YCBCR_P010) {
                    const uint32_t y_bytes = am.stride * am.h;
                    auto *p16 = reinterpret_cast<uint16_t *>(b);
                    for (uint32_t y = 0u; y < am.h; ++y) {
                        for (uint32_t x = 0u; x < am.w; ++x) {
                            const uint16_t y10 = static_cast<uint16_t>((200u + ((x + y + static_cast<uint32_t>(fn)) & 0x1FFu)) << 6);
                            p16[y * (am.stride / 2u) + x] = y10;
                        }
                    }
                    auto *uv16 = reinterpret_cast<uint16_t *>(b + y_bytes);
                    for (uint32_t y = 0u; y < am.h / 2u; ++y) {
                        for (uint32_t x = 0u; x < am.w / 2u; ++x) {
                            uv16[y * (am.stride / 2u) + x * 2u + 0u] = static_cast<uint16_t>(512u << 6);
                            uv16[y * (am.stride / 2u) + x * 2u + 1u] = static_cast<uint16_t>(512u << 6);
                        }
                    }
                } else {
                    for (uint32_t y = 0u; y < am.h; ++y) {
                        for (uint32_t x = 0u; x < am.w; ++x) {
                            b[y * am.stride + x] = static_cast<uint8_t>(48u + ((x + y * 3u + static_cast<uint32_t>(fn) * 5u) & 0x7Fu));
                        }
                    }
                    memset(b + am.stride * am.h, 128, static_cast<size_t>(am.stride) * (am.h / 2u));
                }
                munmap(mp, am.byte_size);
            }
        }

        /* Shutter */
        {
            uint8_t sb[256]{}, rb[64]{};
            struct dijun_aidl_parcel_buf req{}, rep{};
            dijun_aidl_parcel_init(&req, sb, sizeof(sb));
            dijun_aidl_parcel_init(&rep, rb, sizeof(rb));
            dijun_aidl_parcel_write_interface_token(&req, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
            dijun_aidl_parcel_write_i32(&req, 1);
            dijun_aidl_parcel_write_i32(&req, 1);
            dijun_aidl_parcel_write_i32(&req, 1);
            dijun_aidl_parcel_write_i32(&req, 1);
            size_t sp = 0u;
            dijun_aidl_parcel_begin_parcelable(&req, &sp);
            dijun_aidl_parcel_write_i32(&req, fn);
            struct timespec ts{};
            clock_gettime(CLOCK_MONOTONIC, &ts);
            const int64_t tns = static_cast<int64_t>(ts.tv_sec) * 1000000000LL + ts.tv_nsec;
            dijun_aidl_parcel_write_i64(&req, tns);
            dijun_aidl_parcel_write_i64(&req, tns);
            dijun_aidl_parcel_end_parcelable(&req, sp);
            (void)backend->HandleCallbackTransactionForTarget(
                DIJUN_AIDL_LOCAL_DEV_CB_PTR, DIJUN_AIDL_TX_CB_NOTIFY, &req, &rep);
        }

        /* CaptureResult */
        {
            uint8_t mbuf[64]{};
            int64_t exp_ns = 10000000LL;
            uint32_t tags[1] = {DIJUN_ANDROID_SENSOR_EXPOSURE_TIME};
            uint8_t types[1] = {3u};
            uint32_t cnts[1] = {1u};
            const void *datas[1] = {&exp_ns};
            const size_t mlen = dijun_android_meta_build_simple(mbuf, sizeof(mbuf), tags, types, cnts, datas, 1u);

            uint8_t cb[1024]{}, rb[128]{};
            struct dijun_aidl_parcel_buf req{}, rep{};
            dijun_aidl_parcel_init(&req, cb, sizeof(cb));
            dijun_aidl_parcel_init(&rep, rb, sizeof(rb));
            dijun_aidl_parcel_write_interface_token(&req, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
            dijun_aidl_parcel_write_i32(&req, 1);
            dijun_aidl_parcel_write_i32(&req, 1);
            size_t rsp = 0u;
            dijun_aidl_parcel_begin_parcelable(&req, &rsp);
            dijun_aidl_parcel_write_i32(&req, fn);
            dijun_aidl_parcel_write_i64(&req, 0LL);
            dijun_aidl_parcel_write_i32(&req, 1);
            write_camera_meta_parcelable(&req, mbuf, mlen);
            dijun_aidl_parcel_write_i32(&req, 1);
            dijun_aidl_parcel_write_i32(&req, 1);
            size_t bsp = 0u;
            dijun_aidl_parcel_begin_parcelable(&req, &bsp);
            dijun_aidl_parcel_write_i32(&req, stream_id);
            dijun_aidl_parcel_write_i64(&req, bid);
            dijun_aidl_parcel_write_i32(&req, 1);
            size_t nhsp = 0u;
            dijun_aidl_parcel_begin_parcelable(&req, &nhsp);
            dijun_aidl_parcel_write_i32(&req, 0);
            dijun_aidl_parcel_write_i32(&req, 0);
            dijun_aidl_parcel_end_parcelable(&req, nhsp);
            dijun_aidl_parcel_write_i32(&req, 0);
            dijun_aidl_parcel_write_i32(&req, 1);
            size_t f1 = 0u;
            dijun_aidl_parcel_begin_parcelable(&req, &f1);
            dijun_aidl_parcel_write_i32(&req, 0);
            dijun_aidl_parcel_write_i32(&req, 0);
            dijun_aidl_parcel_end_parcelable(&req, f1);
            dijun_aidl_parcel_write_i32(&req, 1);
            size_t f2 = 0u;
            dijun_aidl_parcel_begin_parcelable(&req, &f2);
            dijun_aidl_parcel_write_i32(&req, 0);
            dijun_aidl_parcel_write_i32(&req, 0);
            dijun_aidl_parcel_end_parcelable(&req, f2);
            dijun_aidl_parcel_end_parcelable(&req, bsp);
            dijun_aidl_parcel_write_i32(&req, 0);
            dijun_aidl_parcel_write_i32(&req, 1);
            dijun_aidl_parcel_end_parcelable(&req, rsp);
            (void)backend->HandleCallbackTransactionForTarget(
                DIJUN_AIDL_LOCAL_DEV_CB_PTR, DIJUN_AIDL_TX_CB_CAPTURE_RESULT, &req, &rep);
        }
    }
};

struct dijun_aidl_binder_ops make_track_b_mock_ops()
{
    struct dijun_aidl_binder_ops ops{};
    ops.open_binder = [](const char *, void *) -> int { return 0; };
    ops.close_binder = [](void *) {};
    ops.acquire_handle = [](uint32_t, void *) -> int { return 0; };
    ops.release_handle = [](uint32_t, void *) -> int { return 0; };
    ops.pump_callbacks = [](uint32_t, void *) -> int { return 0; };
    ops.now_us = nullptr;
    ops.transact = [](uint32_t handle, uint32_t code, uint32_t,
                      const struct dijun_aidl_parcel_buf *data,
                      struct dijun_aidl_parcel_buf *reply,
                      void *ctx) -> int {
        auto *m = static_cast<TrackBMockPeer *>(ctx);
        struct dijun_aidl_parcel_buf in = *data;
        in.pos = 0u;
        if (handle == 0u && code == DIJUN_AIDL_TX_ISM_CHECK_SERVICE) {
            char tok[128]{}, svc[128]{};
            read_iface_token(&in, tok, sizeof(tok));
            dijun_aidl_parcel_read_string16(&in, svc, sizeof(svc));
            dijun_aidl_parcel_write_i32(reply, 0);
            if (strcmp(svc, DIJUN_AIDL_PROVIDER_SVC_NAME) == 0) {
                dijun_aidl_parcel_write_strong_binder_handle(reply, 100u, DIJUN_AIDL_STABILITY_VINTF);
            } else if (strcmp(svc, DIJUN_AIDL_ALLOCATOR_SVC_NAME) == 0) {
                dijun_aidl_parcel_write_strong_binder_handle(reply, 140u, DIJUN_AIDL_STABILITY_VINTF);
            } else if (strcmp(svc, DIJUN_AIDL_BGSERVICE_SVC_NAME) == 0) {
                dijun_aidl_parcel_write_strong_binder_handle(reply, 150u, DIJUN_AIDL_STABILITY_VINTF);
            } else {
                dijun_aidl_parcel_write_null_strong_binder(reply);
            }
            return 0;
        }
        if (code == DIJUN_AIDL_TX_INTERFACE) {
            if (handle == 140u) { dijun_aidl_parcel_write_string16(reply, DIJUN_AIDL_ALLOCATOR_DESCRIPTOR); return 0; }
            if (handle == 150u) { dijun_aidl_parcel_write_string16(reply, DIJUN_AIDL_BGSERVICE_DESCRIPTOR); return 0; }
            return -ENOENT;
        }
        if (handle == 150u && code == DIJUN_AIDL_TX_BGS_SET_EVENT_CB) {
            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_i32(reply, 4242);
            return 0;
        }
        if (handle == 140u && code == DIJUN_AIDL_TX_ALLOC_ALLOCATE2) {
            char tok[128]{};
            read_iface_token(&in, tok, sizeof(tok));
            int32_t bdi_nn = 0;
            dijun_aidl_parcel_read_i32(&in, &bdi_nn);
            size_t bdi_end = 0u;
            dijun_aidl_parcel_begin_read_parcelable(&in, &bdi_end);
            uint8_t name_bytes[128]{};
            size_t nlen = 0u;
            int32_t req_w = 160, req_h = 120, req_layers = 1, fmt = DIJUN_HAL_PIXEL_FMT_YCBCR_420_888;
            int64_t req_usage = 0LL, req_res = 0LL;
            dijun_aidl_parcel_read_byte_array(&in, name_bytes, sizeof(name_bytes), &nlen);
            dijun_aidl_parcel_read_i32(&in, &req_w);
            dijun_aidl_parcel_read_i32(&in, &req_h);
            dijun_aidl_parcel_read_i32(&in, &req_layers);
            dijun_aidl_parcel_read_i32(&in, &fmt);
            dijun_aidl_parcel_read_i64(&in, &req_usage);
            dijun_aidl_parcel_read_i64(&in, &req_res);
            dijun_aidl_parcel_end_read_parcelable(&in, bdi_end);
            if (fmt == DIJUN_HAL_PIXEL_FMT_BLOB && req_h != 1) {
                dijun_aidl_parcel_write_i32(reply, -8);
                dijun_aidl_parcel_write_string16(reply, "ERROR: Height for format BLOB must be 1.");
                return 0;
            }
            const bool is_blob = (fmt == DIJUN_HAL_PIXEL_FMT_BLOB);
            const uint32_t w = (req_w >= 2) ? static_cast<uint32_t>(req_w) : 160u;
            const uint32_t h = (req_h >= 1) ? static_cast<uint32_t>(req_h) : 1u;
            const bool is_16b = (fmt == DIJUN_HAL_PIXEL_FMT_RAW16 || fmt == DIJUN_HAL_PIXEL_FMT_YCBCR_P010);
            const uint32_t stride = is_blob ? w : (((is_16b ? (w * 2u) : w) + 255u) & ~255u);
            const uint32_t bytes = (is_blob || fmt == DIJUN_HAL_PIXEL_FMT_RAW16)
                                       ? (stride * h)
                                       : ((stride * h * 3u) / 2u);
            int dma_fd = make_memfd("t37b_dma", bytes);
            int attr_fd = make_memfd("t37b_attr", 4096u);
            int ret_dma = fcntl(dma_fd, F_DUPFD_CLOEXEC, 0);
            int ret_attr = fcntl(attr_fd, F_DUPFD_CLOEXEC, 0);
            pthread_mutex_lock(&m->mu);
            m->allocs.push_back({dma_fd, attr_fd, w, h, stride, bytes, fmt});
            pthread_mutex_unlock(&m->mu);

            struct dijun_xring_private_handle xph{};
            dijun_aidl_fill_xring_private_handle(&xph, ret_dma, ret_attr, 4096ULL, w, h, stride,
                                                 static_cast<uint32_t>(fmt), bytes);
            int32_t *xi = reinterpret_cast<int32_t *>(&xph.magic);
            xi[11] = 0;
            xi[12] = is_blob ? 0x21 : (is_16b ? 0x104 : 0x100);
            xi[13] = 0x1;
            xi[14] = 0;
            xi[15] = static_cast<int32_t>(stride);
            xi[21] = is_blob ? 0 : static_cast<int32_t>(stride * h);
            xi[22] = is_blob ? 0 : static_cast<int32_t>(stride);
            xi[35] = static_cast<int32_t>(bytes);

            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_i32(reply, 1);
            size_t asp = 0u;
            dijun_aidl_parcel_begin_parcelable(reply, &asp);
            dijun_aidl_parcel_write_i32(reply, static_cast<int32_t>(stride));
            dijun_aidl_parcel_write_i32(reply, 1);
            dijun_aidl_parcel_write_i32(reply, 1);
            dijun_aidl_parcel_write_xring_native_handle(reply, &xph);
            dijun_aidl_parcel_end_parcelable(reply, asp);
            return 0;
        }
        if (handle == 100u && code == DIJUN_AIDL_TX_PROV_SET_CALLBACK) {
            dijun_aidl_parcel_write_i32(reply, 0);
            return 0;
        }
        if (handle == 100u && code == DIJUN_AIDL_TX_PROV_GET_VENDOR_TAGS) {
            dijun_aidl_parcel_write_i32(reply, 0);
            if (m->expose_sdk_vtag) {
                dijun_aidl_parcel_write_i32(reply, 1);
                dijun_aidl_parcel_write_i32(reply, 1);
                size_t ssp = 0u;
                dijun_aidl_parcel_begin_parcelable(reply, &ssp);
                dijun_aidl_parcel_write_string16(reply, "com.xiaomi.camera.sdk");
                dijun_aidl_parcel_write_i32(reply, 1);
                dijun_aidl_parcel_write_i32(reply, 1);
                size_t tsp = 0u;
                dijun_aidl_parcel_begin_parcelable(reply, &tsp);
                dijun_aidl_parcel_write_i32(reply, static_cast<int32_t>(TrackBMockPeer::kSdkEnabledTag));
                dijun_aidl_parcel_write_string16(reply, "enabled");
                dijun_aidl_parcel_write_i32(reply, 0); /* TYPE_BYTE */
                dijun_aidl_parcel_end_parcelable(reply, tsp);
                dijun_aidl_parcel_end_parcelable(reply, ssp);
            } else {
                dijun_aidl_parcel_write_i32(reply, 0);
            }
            return 0;
        }
        if (handle == 100u && code == DIJUN_AIDL_TX_PROV_GET_CAM_IDS) {
            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_i32(reply, 2);
            dijun_aidl_parcel_write_string16(reply, "device@1.1/vendor_xring/0");
            dijun_aidl_parcel_write_string16(reply, "device@1.1/vendor_xring/1");
            return 0;
        }
        if (handle == 100u && code == DIJUN_AIDL_TX_PROV_GET_CAM_DEV) {
            char tok[128]{}, cid[128]{};
            read_iface_token(&in, tok, sizeof(tok));
            dijun_aidl_parcel_read_string16(&in, cid, sizeof(cid));
            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_strong_binder_handle(reply, (strstr(cid, "/1") != nullptr) ? 201u : 200u,
                                                         DIJUN_AIDL_STABILITY_VINTF);
            return 0;
        }
        if ((handle == 200u || handle == 201u) && code == DIJUN_AIDL_TX_DEV_GET_CHARS) {
            const bool is_front = (handle == 201u);
            uint8_t mbuf[512]{};
            const uint8_t facing = is_front ? DIJUN_ANDROID_LENS_FACING_FRONT : DIJUN_ANDROID_LENS_FACING_BACK;
            const int32_t orient = is_front ? 270 : 90;
            const uint8_t flash = is_front ? 0u : 1u;
            const float fl = is_front ? 3.50f : 6.72f;
            const uint8_t caps[1] = {DIJUN_ANDROID_CAP_LOGICAL_MULTI_CAMERA};
            const int32_t active[4] = {0, 0, 4096, 3072};
            const uint8_t hbm_ver = 0u;
            const uint8_t phys_ids[] = "2\0" "3\0" "4\0";
            const int32_t jpeg_max_sz = 4 * 1024 * 1024;
            uint32_t tags[9]; uint8_t types[9]; uint32_t cnts[9]; const void *datas[9];
            size_t n = 0u;
            tags[n] = DIJUN_ANDROID_FLASH_INFO_AVAILABLE; types[n] = 0u; cnts[n] = 1u; datas[n] = &flash; ++n;
            tags[n] = DIJUN_ANDROID_JPEG_MAX_SIZE; types[n] = 1u; cnts[n] = 1u; datas[n] = &jpeg_max_sz; ++n;
            tags[n] = DIJUN_ANDROID_LENS_FACING; types[n] = 0u; cnts[n] = 1u; datas[n] = &facing; ++n;
            tags[n] = DIJUN_ANDROID_LENS_INFO_AVAILABLE_FOCAL_LENGTHS; types[n] = 2u; cnts[n] = 1u; datas[n] = &fl; ++n;
            if (!is_front) { tags[n] = DIJUN_ANDROID_REQUEST_AVAILABLE_CAPABILITIES; types[n] = 0u; cnts[n] = 1u; datas[n] = caps; ++n; }
            tags[n] = DIJUN_ANDROID_SENSOR_ORIENTATION; types[n] = 1u; cnts[n] = 1u; datas[n] = &orient; ++n;
            tags[n] = DIJUN_ANDROID_SENSOR_INFO_ACTIVE_ARRAY_SIZE; types[n] = 1u; cnts[n] = 4u; datas[n] = active; ++n;
            tags[n] = DIJUN_ANDROID_INFO_SUPPORTED_BUFFER_MANAGEMENT_VERSION; types[n] = 0u; cnts[n] = 1u; datas[n] = &hbm_ver; ++n;
            if (!is_front) { tags[n] = DIJUN_ANDROID_LOGICAL_MULTI_CAMERA_PHYSICAL_IDS; types[n] = 0u; cnts[n] = sizeof(phys_ids); datas[n] = phys_ids; ++n; }
            const size_t mlen = dijun_android_meta_build_simple(mbuf, sizeof(mbuf), tags, types, cnts, datas, n);
            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_i32(reply, 1);
            write_camera_meta_parcelable(reply, mbuf, mlen);
            return 0;
        }
        if ((handle == 200u || handle == 201u) && code == DIJUN_AIDL_TX_DEV_OPEN) {
            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_strong_binder_handle(reply, (handle == 201u) ? 301u : 300u,
                                                         DIJUN_AIDL_STABILITY_VINTF);
            return 0;
        }
        if ((handle == 300u || handle == 301u) && code == DIJUN_AIDL_TX_SESS_CONFIGURE) {
            char tok[128]{};
            read_iface_token(&in, tok, sizeof(tok));
            int32_t cfg_nn = 0, scnt = 0;
            dijun_aidl_parcel_read_i32(&in, &cfg_nn);
            size_t cfg_end = 0u;
            dijun_aidl_parcel_begin_read_parcelable(&in, &cfg_end);
            dijun_aidl_parcel_read_i32(&in, &scnt);
            std::vector<int32_t> sids, fmts, dss;
            for (int32_t i = 0; i < scnt; ++i) {
                int32_t snn = 0, id = 0, stype = 0, w = 0, h = 0, fmt = 0, ds = 0, rot = 0, bsz = 0;
                int64_t usage = 0LL;
                char phys[32]{};
                dijun_aidl_parcel_read_i32(&in, &snn);
                size_t send = 0u;
                dijun_aidl_parcel_begin_read_parcelable(&in, &send);
                dijun_aidl_parcel_read_i32(&in, &id);
                dijun_aidl_parcel_read_i32(&in, &stype);
                dijun_aidl_parcel_read_i32(&in, &w);
                dijun_aidl_parcel_read_i32(&in, &h);
                dijun_aidl_parcel_read_i32(&in, &fmt);
                dijun_aidl_parcel_read_i64(&in, &usage);
                dijun_aidl_parcel_read_i32(&in, &ds);
                dijun_aidl_parcel_read_i32(&in, &rot);
                dijun_aidl_parcel_read_string16(&in, phys, sizeof(phys));
                dijun_aidl_parcel_read_i32(&in, &bsz);
                dijun_aidl_parcel_end_read_parcelable(&in, send);
                sids.push_back(id);
                fmts.push_back(fmt);
                dss.push_back(ds);
            }
            int32_t op_mode = 0;
            dijun_aidl_parcel_read_i32(&in, &op_mode);
            bool sess_has_sdk = false;
            uint8_t sess_sdk_val = 0u;
            int32_t sp_nn = 0;
            if (dijun_aidl_parcel_read_i32(&in, &sp_nn) && sp_nn != 0) {
                size_t sp_end = 0u;
                if (dijun_aidl_parcel_begin_read_parcelable(&in, &sp_end)) {
                    uint8_t smbuf[512]{};
                    size_t smlen = 0u;
                    if (dijun_aidl_parcel_read_byte_array(&in, smbuf, sizeof(smbuf), &smlen) && smlen > 0u) {
                        size_t vn = 0u;
                        uint8_t vv = 0u;
                        if (dijun_android_meta_find_u8(smbuf, smlen, TrackBMockPeer::kSdkEnabledTag, &vv, 1u, &vn) && vn == 1u) {
                            sess_has_sdk = true;
                            sess_sdk_val = vv;
                        }
                    }
                    dijun_aidl_parcel_end_read_parcelable(&in, sp_end);
                }
            }
            dijun_aidl_parcel_end_read_parcelable(&in, cfg_end);

            pthread_mutex_lock(&m->mu);
            ++m->configure_calls;
            m->last_op_mode = op_mode;
            m->last_sess_had_sdk_enabled = sess_has_sdk;
            m->last_sess_sdk_enabled_val = sess_sdk_val;
            m->last_cfg_sids = sids;
            m->last_cfg_fmts = fmts;
            m->last_cfg_ds = dss;
            if (op_mode == static_cast<int32_t>(DIJUN_OS4_OPMODE_SAT_MULTI_CAM)) {
                for (int32_t f : fmts) {
                    if (f == DIJUN_HAL_PIXEL_FMT_YCBCR_P010) ++m->forbid_0x9002_p010_hits;
                }
            }
            const bool fail_eio = m->inject_configure_eio;
            const bool fail_epipe = m->inject_configure_epipe;
            pthread_mutex_unlock(&m->mu);

            if (fail_eio) return -EIO;
            if (fail_epipe) return -EPIPE;

            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_i32(reply, static_cast<int32_t>(sids.size()));
            for (size_t i = 0u; i < sids.size(); ++i) {
                dijun_aidl_parcel_write_i32(reply, 1);
                size_t hsp = 0u;
                dijun_aidl_parcel_begin_parcelable(reply, &hsp);
                dijun_aidl_parcel_write_i32(reply, sids[i]);
                dijun_aidl_parcel_write_i32(reply, (fmts[i] == DIJUN_HAL_PIXEL_FMT_IMPL_DEFINED)
                                                       ? DIJUN_HAL_PIXEL_FMT_YCBCR_420_888
                                                       : fmts[i]);
                dijun_aidl_parcel_write_i64(reply, 0x20103LL);
                dijun_aidl_parcel_write_i64(reply, 0LL);
                dijun_aidl_parcel_write_i32(reply, 6);
                dijun_aidl_parcel_write_i32(reply, dss[i]);
                dijun_aidl_parcel_write_string16(reply, "");
                dijun_aidl_parcel_write_bool(reply, false);
                dijun_aidl_parcel_end_parcelable(reply, hsp);
            }
            return 0;
        }
        if ((handle == 300u || handle == 301u) && code == DIJUN_AIDL_TX_SESS_PROC_REQ) {
            char tok[128]{};
            read_iface_token(&in, tok, sizeof(tok));
            int32_t rcnt = 0, rnn = 0, fn = 0, mnn = 0, inn = 0, iw = 0, ih = 0, ob_cnt = 0, ob_nn = 0, sid = 1;
            int64_t fmq = 0, bid = 0LL;
            dijun_aidl_parcel_read_i32(&in, &rcnt);
            dijun_aidl_parcel_read_i32(&in, &rnn);
            size_t rend = 0u;
            dijun_aidl_parcel_begin_read_parcelable(&in, &rend);
            dijun_aidl_parcel_read_i32(&in, &fn);
            dijun_aidl_parcel_read_i64(&in, &fmq);
            dijun_aidl_parcel_read_i32(&in, &mnn);
            bool req_has_sdk = false;
            uint8_t req_sdk_val = 0u;
            if (mnn) {
                size_t mend = 0u;
                dijun_aidl_parcel_begin_read_parcelable(&in, &mend);
                uint8_t dummy[1536]{}; size_t dlen = 0u;
                if (dijun_aidl_parcel_read_byte_array(&in, dummy, sizeof(dummy), &dlen) && dlen > 0u) {
                    size_t vn = 0u;
                    uint8_t vv = 0u;
                    if (dijun_android_meta_find_u8(dummy, dlen, TrackBMockPeer::kSdkEnabledTag, &vv, 1u, &vn) && vn == 1u) {
                        req_has_sdk = true;
                        req_sdk_val = vv;
                    }
                }
                dijun_aidl_parcel_end_read_parcelable(&in, mend);
            }
            dijun_aidl_parcel_read_i32(&in, &inn);
            if (inn) {
                size_t iend = 0u;
                dijun_aidl_parcel_begin_read_parcelable(&in, &iend);
                dijun_aidl_parcel_end_read_parcelable(&in, iend);
            }
            dijun_aidl_parcel_read_i32(&in, &iw);
            dijun_aidl_parcel_read_i32(&in, &ih);
            dijun_aidl_parcel_read_i32(&in, &ob_cnt);
            dijun_aidl_parcel_read_i32(&in, &ob_nn);
            size_t ob_end = 0u;
            dijun_aidl_parcel_begin_read_parcelable(&in, &ob_end);
            dijun_aidl_parcel_read_i32(&in, &sid);
            dijun_aidl_parcel_read_i64(&in, &bid);
            dijun_aidl_parcel_end_read_parcelable(&in, ob_end);
            dijun_aidl_parcel_end_read_parcelable(&in, rend);

            pthread_mutex_lock(&m->mu);
            ++m->proc_req_calls;
            m->last_req_had_sdk_enabled = req_has_sdk;
            m->last_req_sdk_enabled_val = req_sdk_val;
            if (sid == DIJUN_AIDL_STREAM_PREVIEW) ++m->proc_req_sid1_calls;
            else if (sid == DIJUN_AIDL_STREAM_VIDEO) ++m->proc_req_sid2_calls;
            else if (sid == DIJUN_AIDL_STREAM_STILL) ++m->still_req_calls;
            pthread_mutex_unlock(&m->mu);

            if (bid == 0LL) {
                size_t aidx = SIZE_MAX;
                bid = m->RequestOneHbmBufferFromClient(sid, &aidx);
            }
            bool do_async = false;
            pthread_mutex_lock(&m->mu);
            if (m->async_video_pipe && sid == DIJUN_AIDL_STREAM_VIDEO && m->async_frame_interval_ms > 0u) {
                do_async = true;
                ++m->inflight_sid2_now;
                if (m->inflight_sid2_now > m->inflight_sid2_peak) {
                    m->inflight_sid2_peak = m->inflight_sid2_now;
                }
                const uint64_t now_ns = TrackBMockPeer::MonoNsNow();
                const uint64_t step_ns = static_cast<uint64_t>(m->async_frame_interval_ms) * 1000000ULL;
                const uint64_t base_ns = (m->last_due_ns > now_ns) ? m->last_due_ns : now_ns;
                const uint64_t due_ns = base_ns + step_ns;
                m->last_due_ns = due_ns;
                m->async_q.push_back({fn, sid, bid, due_ns});
                pthread_cond_signal(&m->async_cv);
            }
            pthread_mutex_unlock(&m->mu);
            if (!do_async) {
                m->FillFrameAndDeliver(fn, sid, bid);
            }
            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_i32(reply, 1);
            return 0;
        }
        if ((handle == 300u || handle == 301u) &&
            (code == DIJUN_AIDL_TX_SESS_FLUSH || code == DIJUN_AIDL_TX_SESS_CLOSE)) {
            dijun_aidl_parcel_write_i32(reply, 0);
            return 0;
        }
        return -ENOSYS;
    };
    return ops;
}

struct dijun_aidl_lease_ops make_ok_lease_ops()
{
    struct dijun_aidl_lease_ops lops{};
    lops.request = [](const char *, const char *, char *rb, size_t rcap, uint32_t, void *) -> int {
        snprintf(rb, rcap, "OK LEASE=7 PID=777");
        return 0;
    };
    return lops;
}

/* ==================== Minimal BufferProducer Mock Sink (Preview & HiRecorder) ==================== */

struct BpParcel {
    std::vector<uint8_t> bytes;
    std::vector<int> fds;
    size_t pos = 0u;
    size_t fd_pos = 0u;
    ~BpParcel()
    {
        for (int fd : fds) if (fd >= 0) close(fd);
    }
};

void *bp_new(void *) { return new BpParcel(); }
void bp_del(void *, void *p) { delete static_cast<BpParcel *>(p); }
void bp_append(BpParcel *p, const void *src, size_t n)
{
    const auto *b = static_cast<const uint8_t *>(src);
    p->bytes.insert(p->bytes.end(), b, b + n);
}
bool bp_consume(BpParcel *p, void *dst, size_t n)
{
    if (p->pos + n > p->bytes.size()) return false;
    memcpy(dst, p->bytes.data() + p->pos, n);
    p->pos += n;
    return true;
}
bool bp_write_i32(void *p, int32_t v) { bp_append(static_cast<BpParcel *>(p), &v, 4u); return true; }
bool bp_write_u32(void *p, uint32_t v) { bp_append(static_cast<BpParcel *>(p), &v, 4u); return true; }
bool bp_write_tok(void *p, const char16_t *, size_t) { return bp_write_u32(p, 0x55AA1234u); }
bool bp_write_i64(void *p, int64_t v) { bp_append(static_cast<BpParcel *>(p), &v, 8u); return true; }
bool bp_write_u64(void *p, uint64_t v) { bp_append(static_cast<BpParcel *>(p), &v, 8u); return true; }
bool bp_write_bool(void *p, bool v) { uint8_t b = v ? 1u : 0u; bp_append(static_cast<BpParcel *>(p), &b, 1u); return true; }
bool bp_write_str(void *p, const char *s)
{
    const uint32_t len = s ? static_cast<uint32_t>(strlen(s)) : 0u;
    bp_write_u32(p, len);
    if (len > 0u) bp_append(static_cast<BpParcel *>(p), s, len);
    return true;
}
bool bp_write_fd(void *p, int fd)
{
    int dup_fd = (fd >= 0) ? fcntl(fd, F_DUPFD_CLOEXEC, 0) : -1;
    static_cast<BpParcel *>(p)->fds.push_back(dup_fd);
    return dup_fd >= 0;
}
bool bp_read_i32(void *p, int32_t *o) { return bp_consume(static_cast<BpParcel *>(p), o, 4u); }
bool bp_read_u32(void *p, uint32_t *o) { return bp_consume(static_cast<BpParcel *>(p), o, 4u); }
bool bp_read_i64(void *p, int64_t *o) { return bp_consume(static_cast<BpParcel *>(p), o, 8u); }
bool bp_read_u64(void *p, uint64_t *o) { return bp_consume(static_cast<BpParcel *>(p), o, 8u); }
bool bp_read_dbl(void *p, double *o) { return bp_consume(static_cast<BpParcel *>(p), o, 8u); }
bool bp_read_bool(void *p, bool *o)
{
    uint8_t b = 0u;
    if (!bp_consume(static_cast<BpParcel *>(p), &b, 1u)) return false;
    *o = (b != 0u);
    return true;
}
bool bp_read_str(void *p, std::string *o)
{
    uint32_t len = 0u;
    if (!bp_read_u32(p, &len) || len > 4096u) return false;
    o->resize(len);
    return len == 0u || bp_consume(static_cast<BpParcel *>(p), &(*o)[0], len);
}
int bp_read_fd(void *p)
{
    auto *bp = static_cast<BpParcel *>(p);
    if (bp->fd_pos >= bp->fds.size()) return -1;
    int fd = bp->fds[bp->fd_pos++];
    return (fd >= 0) ? fcntl(fd, F_DUPFD_CLOEXEC, 0) : -1;
}
bool bp_read_u32_vec(void *p, std::vector<uint32_t> *o)
{
    uint32_t n = 0u;
    if (!bp_read_u32(p, &n) || n > 1024u) return false;
    o->resize(n);
    for (uint32_t i = 0u; i < n; ++i) {
        if (!bp_read_u32(p, &(*o)[i])) return false;
    }
    return true;
}

struct MockSurfaceSink {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    int32_t next_seq = 1;
    int flush_count = 0;
    int active_fd = -1;
    size_t active_sz = 0u;
    int32_t last_req_fmt = 0;
    int32_t last_w = 0;
    int32_t last_h = 0;
    int32_t last_stride = 0;
    std::vector<uint8_t> last_y_bytes;
    int64_t last_pts_ns = 0;
    bool pts_monotonic_ok = true;
    ~MockSurfaceSink()
    {
        if (active_fd >= 0) close(active_fd);
        pthread_mutex_destroy(&mu);
    }
};

int32_t mock_bp_send(void *, void *tok, uint32_t code, const void *dp, void *rp, bool, int32_t)
{
    auto *sink = static_cast<MockSurfaceSink *>(tok);
    auto *req = const_cast<BpParcel *>(static_cast<const BpParcel *>(dp));
    auto *rep = static_cast<BpParcel *>(rp);
    uint32_t magic = 0u;
    (void)bp_read_u32(req, &magic);
    if (code == DIJUN_BP_DISCONNECT) {
        bp_write_i32(rep, 0);
        bp_write_u32(rep, 0u);
        return 0;
    }
    pthread_mutex_lock(&sink->mu);
    if (code == DIJUN_BP_CONNECT) {
        bp_write_i32(rep, 0);
        pthread_mutex_unlock(&sink->mu);
        return 0;
    }
    if (code == DIJUN_BP_REQUEST_BUFFER) {
        int32_t w = 0, h = 0, align = 0, fmt = 0;
        (void)bp_read_i32(req, &w);
        (void)bp_read_i32(req, &h);
        (void)bp_read_i32(req, &align);
        (void)bp_read_i32(req, &fmt);
        sink->last_req_fmt = fmt;
        const bool is_p010 = (fmt == DIJUN_PIXEL_FMT_YCBCR_P010 || fmt == DIJUN_PIXEL_FMT_YCRCB_P010);
        const int32_t stride = static_cast<int32_t>(dijun_cam_align256(static_cast<uint32_t>(w) * (is_p010 ? 2u : 1u)));
        const size_t raw_sz = static_cast<size_t>(stride) * (static_cast<size_t>(h) + static_cast<size_t>(h >> 1));
        const size_t tot_sz = ((raw_sz + 4095u) & ~4095u) + 4096u;
        if (sink->active_fd >= 0) close(sink->active_fd);
        sink->active_fd = make_memfd("t37b_surf", tot_sz);
        sink->active_sz = tot_sz;
        sink->last_w = w;
        sink->last_h = h;
        sink->last_stride = stride;
        void *tp = mmap(nullptr, 4096u, PROT_READ | PROT_WRITE, MAP_SHARED,
                        sink->active_fd, static_cast<off_t>(tot_sz - 4096u));
        if (tp != MAP_FAILED) {
            memset(tp, 0, 4096u);
            auto *hu = static_cast<uint32_t *>(tp);
            hu[0] = 0x444D5441u;
            hu[1] = 4u;
            munmap(tp, 4096u);
        }
        const int32_t seq = sink->next_seq++;
        bp_write_i32(rep, 0);
        bp_write_u32(rep, static_cast<uint32_t>(seq));
        bp_write_bool(rep, true);
        bp_write_u32(rep, 0u);
        bp_write_u32(rep, 0u);
        bp_write_i32(rep, w);
        bp_write_i32(rep, stride);
        bp_write_i32(rep, h);
        bp_write_i32(rep, static_cast<int32_t>(tot_sz));
        bp_write_i32(rep, fmt);
        bp_write_u64(rep, 0xbULL);
        bp_write_u64(rep, 0ULL);
        bp_write_bool(rep, true);
        bp_write_fd(rep, sink->active_fd);
        bp_write_bool(rep, false);
        bp_write_i32(rep, 0);
        bp_write_i32(rep, 0);
        bp_write_i32(rep, w);
        bp_write_i32(rep, h);
        bp_write_u64(rep, 0xbULL);
        bp_write_i32(rep, fmt);
        bp_write_i32(rep, -1);
        bp_write_u32(rep, 0u);
        pthread_mutex_unlock(&sink->mu);
        return 0;
    }
    if (code == DIJUN_BP_FLUSH_BUFFER) {
        uint32_t seq = 0u;
        uint32_t ecnt = 0u;
        (void)bp_read_u32(req, &seq);
        (void)bp_read_u32(req, &ecnt);
        /* Skip fence + damage if present; track flush count and monotonic timestamp from wall */
        struct timespec ts{};
        clock_gettime(CLOCK_MONOTONIC, &ts);
        const int64_t now_ns = static_cast<int64_t>(ts.tv_sec) * 1000000000LL + ts.tv_nsec;
        if (sink->flush_count > 0 && now_ns < sink->last_pts_ns) {
            sink->pts_monotonic_ok = false;
        }
        sink->last_pts_ns = now_ns;
        ++sink->flush_count;
        if (sink->active_fd >= 0) {
            if (sink->last_w >= 4 && sink->last_h >= 4 && sink->last_stride >= sink->last_w &&
                sink->last_req_fmt != DIJUN_PIXEL_FMT_YCBCR_P010 &&
                sink->last_req_fmt != DIJUN_PIXEL_FMT_YCRCB_P010) {
                const size_t y_sz = static_cast<size_t>(sink->last_stride) * static_cast<size_t>(sink->last_h);
                if (y_sz <= sink->active_sz) {
                    void *ym = mmap(nullptr, y_sz, PROT_READ, MAP_SHARED, sink->active_fd, 0);
                    if (ym != MAP_FAILED) {
                        const auto *yb = static_cast<const uint8_t *>(ym);
                        sink->last_y_bytes.assign(yb, yb + y_sz);
                        munmap(ym, y_sz);
                    }
                }
            }
            close(sink->active_fd);
            sink->active_fd = -1;
        }
        bp_write_i32(rep, 0);
        pthread_mutex_unlock(&sink->mu);
        return 0;
    }
    bp_write_i32(rep, 0);
    pthread_mutex_unlock(&sink->mu);
    return 0;
}

const DijunParcelOps g_mock_bp_ops = {
    nullptr, mock_bp_send, bp_new, bp_del, bp_write_tok,
    bp_write_i32, bp_write_u32, bp_write_i64, bp_write_u64, bp_write_bool, bp_write_str, bp_write_fd,
    bp_read_i32, bp_read_u32, bp_read_i64, bp_read_u64, bp_read_dbl, bp_read_bool, bp_read_str,
    bp_read_fd, bp_read_u32_vec,
};

struct ServerRunner {
    DijunCamServerCore *core = nullptr;
    std::string sock;
    volatile sig_atomic_t stop = 0;
    pthread_t tid = 0;
    bool started = false;

    static void *Entry(void *arg)
    {
        auto *self = static_cast<ServerRunner *>(arg);
        (void)self->core->RunLoop(self->sock.c_str(), true, &self->stop);
        return nullptr;
    }
    bool Start(DijunCamServerCore *c, const std::string &s)
    {
        core = c; sock = s; stop = 0;
        unlink(sock.c_str());
        if (pthread_create(&tid, nullptr, Entry, this) != 0) return false;
        started = true;
        for (int i = 0; i < 60 && access(sock.c_str(), F_OK) != 0; ++i) usleep(5000u);
        return access(sock.c_str(), F_OK) == 0;
    }
    void Stop()
    {
        if (!started) return;
        __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
        int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd >= 0) {
            struct sockaddr_un sa{};
            sa.sun_family = AF_UNIX;
            strncpy(sa.sun_path, sock.c_str(), sizeof(sa.sun_path) - 1u);
            (void)connect(fd, reinterpret_cast<struct sockaddr *>(&sa), sizeof(sa));
            close(fd);
        }
        pthread_join(tid, nullptr);
        started = false;
        unlink(sock.c_str());
    }
};

std::vector<uint8_t> make_fps_blob(int32_t fmin, int32_t fmax)
{
    MetaEntry e{};
    e.tag_id = OHOS_CONTROL_FPS_RANGES;
    e.data_type = OHOS_META_TYPE_INT32;
    e.count = 2u;
    e.raw.resize(8u);
    memcpy(e.raw.data(), &fmin, 4u);
    memcpy(e.raw.data() + 4u, &fmax, 4u);
    std::vector<uint8_t> out;
    (void)OhosMetadataCodec::EncodeEntries({e}, out);
    return out;
}

void run_t4_t5_storm_guard_and_video_multistream(const std::string &scratch)
{
    const std::string conf_path = scratch + "/t37b_prov.conf";
    const std::string cam_sock = scratch + "/t37b_cam.sock";
    const std::string diag_path = scratch + "/t37b_diag.txt";
    const std::string active_state = scratch + "/t37b_active.state";
    const std::string dump_dir = scratch + "/t37b_caps";
    (void)mkdir(dump_dir.c_str(), 0755);
    {
        FILE *fp = fopen(conf_path.c_str(), "w");
        if (fp) {
            fprintf(fp, "enable=1\nbackend_mode=aidl_only\ncontrol_sock_path=%s/mock_prov.v1\n", scratch.c_str());
            fclose(fp);
        }
    }
    setenv("DIJUN_CAM_SOCKET", cam_sock.c_str(), 1);
    setenv("DIJUN_CAM_AIDL_DIAG_PATH", diag_path.c_str(), 1);
    setenv("DIJUN_CAMERA_ACTIVE_STATE_PATH", active_state.c_str(), 1);
    setenv("DIJUN_CAM_ATTACH_WAIT_MS", "0", 1);

    TrackBMockPeer peer;
    CamBackendRouter router;
    TCHECK(router.LoadConfigFile(conf_path.c_str()) == 0, "T45 router LoadConfigFile ok");
    peer.backend = &router.aidl_backend();
    auto mops = make_track_b_mock_ops();
    auto lops = make_ok_lease_ops();
    router.aidl_backend().SetTransportOps(&mops, &peer);
    router.aidl_backend().SetLeaseOps(&lops, nullptr);

    DijunCamServerCore core;
    TCHECK(core.InitAidlBackend(CamBackendRouter::ServerOps(), &router, dump_dir.c_str(), false) == 0,
           "T45 InitAidlBackend ok");
    ServerRunner runner;
    TCHECK(runner.Start(&core, cam_sock), "T45 ServerRunner started");

    DijunCamClientSession cli;
    TCHECK(cli.Connect(cam_sock.c_str()) == 0, "T45 client connect ok");
    DijunCameraHostImpl host(&cli);

    /* ==================== T4: mode=2 streams=1 malformed storm protection ==================== */
    printf("=== [T4] CommitStreams mode=2 streams=1 Storm Guard (hilog.068 Replay) ===\n");
    {
        sptr<HdiBase> dev_b, op_b;
        TCHECK(host.OpenCamera("device/0", nullptr, dev_b) == 0 && dev_b.GetRefPtr() != nullptr, "T4 OpenCamera ok");
        auto *dev = static_cast<DijunCameraDeviceImpl *>(dev_b.GetRefPtr());
        TCHECK(dev->GetStreamOperator(nullptr, op_b) == 0 && op_b.GetRefPtr() != nullptr, "T4 GetStreamOperator ok");
        auto *op = static_cast<DijunStreamOperatorImpl *>(op_b.GetRefPtr());

        /* T4a: Exact hilog.068 malformed mode=2 STILL_CAPTURE-only (4096x1888) x 20 -> 0 ConfigureStreams */
        StreamInfoLite still_only{};
        still_only.streamId_ = 3;
        still_only.width_ = 4096;
        still_only.height_ = 1888;
        still_only.format_ = 2000;
        still_only.encodeType_ = 1;
        still_only.intent_ = DIJUN_STREAM_INTENT_STILL_CAPTURE;
        TCHECK(op->CreateStreams({still_only}) == 0, "T4a CreateStreams still-only ok");
        int einval_cnt = 0;
        for (int i = 0; i < 20; ++i) {
            if (op->CommitStreams(2, {}) == -EINVAL) ++einval_cnt;
        }
        pthread_mutex_lock(&peer.mu);
        const uint32_t cfg_after_4a = peer.configure_calls;
        pthread_mutex_unlock(&peer.mu);
        TCHECK(einval_cnt == 20 && cfg_after_4a == 0u && op->video_malformed_reject_cnt() == 20u,
               "T4a 20x malformed mode=2 still-only rejected (-EINVAL) with 0 backend ConfigureStreams calls");
        TCHECK(op->ReleaseStreams({3}) == 0, "T4a ReleaseStreams ok");

        /* T4b: Repeated identical mode=2 single VIDEO stream (20x) -> 1 ConfigureStreams, 19 deduped */
        StreamInfoLite vid_only{};
        vid_only.streamId_ = 2;
        vid_only.width_ = 160;
        vid_only.height_ = 120;
        vid_only.format_ = 24;
        vid_only.intent_ = DIJUN_STREAM_INTENT_VIDEO;
        TCHECK(op->CreateStreams({vid_only}) == 0, "T4b CreateStreams vid-only ok");
        const auto fps30 = make_fps_blob(30, 30);
        int ok_cnt_4b = 0;
        for (int i = 0; i < 20; ++i) {
            if (op->CommitStreams(2, fps30) == 0) ++ok_cnt_4b;
        }
        pthread_mutex_lock(&peer.mu);
        const uint32_t cfg_after_4b = peer.configure_calls;
        pthread_mutex_unlock(&peer.mu);
        TCHECK(ok_cnt_4b == 20 && cfg_after_4b == 1u && op->video_single_dedupe_hits() == 19u,
               "T4b 20x duplicate mode=2 single video triggers exactly 1 ConfigureStreams (19 deduped)");

        /* T4c: Release+recreate storm of identical mode=2 single VIDEO stream (20x) -> still 1 ConfigureStreams */
        int eagain_cnt_4c = 0;
        for (int i = 0; i < 20; ++i) {
            TCHECK(op->ReleaseStreams({2}) == 0, "T4c ReleaseStreams ok");
            TCHECK(op->CreateStreams({vid_only}) == 0, "T4c re-CreateStreams ok");
            if (op->CommitStreams(2, fps30) == -EAGAIN) ++eagain_cnt_4c;
        }
        pthread_mutex_lock(&peer.mu);
        const uint32_t cfg_after_4c = peer.configure_calls;
        pthread_mutex_unlock(&peer.mu);
        TCHECK(eagain_cnt_4c == 20 && cfg_after_4c == 1u,
               "T4c 20x release+recreate mode=2 single video storm suppressed (-EAGAIN, 0 extra backend rebuilds)");
        TCHECK(op->ReleaseStreams({2}) == 0, "T4c cleanup ok");

        /* T4d: Failing mode=2 single PREVIEW stream (-EIO) x 20 -> 1 ConfigureStreams (backoff, zero retry storm) */
        pthread_mutex_lock(&peer.mu);
        peer.inject_configure_eio = true;
        pthread_mutex_unlock(&peer.mu);
        StreamInfoLite prev_only{};
        prev_only.streamId_ = 1;
        prev_only.width_ = 160;
        prev_only.height_ = 120;
        prev_only.format_ = 24;
        prev_only.intent_ = DIJUN_STREAM_INTENT_PREVIEW;
        TCHECK(op->CreateStreams({prev_only}) == 0, "T4d CreateStreams prev-only ok");
        int eio_cnt_4d = 0;
        for (int i = 0; i < 20; ++i) {
            if (op->CommitStreams(2, fps30) == -EIO) ++eio_cnt_4d;
        }
        pthread_mutex_lock(&peer.mu);
        const uint32_t cfg_after_4d = peer.configure_calls;
        peer.inject_configure_eio = false;
        pthread_mutex_unlock(&peer.mu);
        TCHECK(eio_cnt_4d == 20 && cfg_after_4d == 2u,
               "T4d 20x failing mode=2 single preview triggers exactly 1 ConfigureStreams (exponential backoff)");
        TCHECK(op->ReleaseStreams({1}) == 0, "T4d cleanup ok");

        /* T4e: Exact b000037 hilog.088 replay — mode=2 streams=2 (Preview+Photo, NO Video)
         * triggering -EPIPE x 20 -> MUST trip immediately (<= 2 calls, < 500ms, ZERO 25x storm)! */
        {
            auto mono_ms = []() -> uint64_t {
                struct timespec ts{};
                clock_gettime(CLOCK_MONOTONIC, &ts);
                return static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
                       static_cast<uint64_t>(ts.tv_nsec) / 1000000ULL;
            };
            pthread_mutex_lock(&peer.mu);
            const uint32_t cfg_before_4e = peer.configure_calls;
            peer.inject_configure_epipe = true;
            pthread_mutex_unlock(&peer.mu);

            StreamInfoLite prev_4e{}, still_4e{};
            prev_4e.streamId_ = 1;
            prev_4e.width_ = 1920;
            prev_4e.height_ = 1080;
            prev_4e.format_ = 24;
            prev_4e.intent_ = DIJUN_STREAM_INTENT_PREVIEW;
            still_4e.streamId_ = 3;
            still_4e.width_ = 4096;
            still_4e.height_ = 1888;
            still_4e.format_ = 2000;
            still_4e.encodeType_ = 1;
            still_4e.intent_ = DIJUN_STREAM_INTENT_STILL_CAPTURE;
            TCHECK(op->CreateStreams({prev_4e, still_4e}) == 0, "T4e CreateStreams mode=2 prev+still ok");
            const uint64_t t0 = mono_ms();
            int epipe_cnt_4e = 0;
            for (int i = 0; i < 20; ++i) {
                if (op->CommitStreams(2, fps30) == -EPIPE) ++epipe_cnt_4e;
            }
            const uint64_t dt_4e = mono_ms() - t0;
            pthread_mutex_lock(&peer.mu);
            const uint32_t cfg_delta_4e = peer.configure_calls - cfg_before_4e;
            peer.inject_configure_epipe = false;
            pthread_mutex_unlock(&peer.mu);
            TCHECK(epipe_cnt_4e == 20 && cfg_delta_4e >= 1u && cfg_delta_4e <= 2u && dt_4e < 500ULL,
                   "T4e mode=2 streams=2 (no Video) -EPIPE x20 trips breaker in <=2 calls and <500ms");
            printf("  [T4e] mode=2 streams=2 (no Video) -EPIPE x20 -> cfg_calls=%u dt=%llu ms\n",
                   cfg_delta_4e, static_cast<unsigned long long>(dt_4e));
            TCHECK(op->ReleaseStreams({1, 3}) == 0, "T4e cleanup ok");

            /* T4f: Even complete mode=2 streams=3 hitting -EPIPE continuously MUST break in <=2 calls, <500ms */
            pthread_mutex_lock(&peer.mu);
            const uint32_t cfg_before_4f = peer.configure_calls;
            peer.inject_configure_epipe = true;
            pthread_mutex_unlock(&peer.mu);
            StreamInfoLite vid_4f{};
            vid_4f.streamId_ = 2;
            vid_4f.width_ = 160;
            vid_4f.height_ = 120;
            vid_4f.format_ = 24;
            vid_4f.intent_ = DIJUN_STREAM_INTENT_VIDEO;
            prev_4e.width_ = 160;
            prev_4e.height_ = 120;
            TCHECK(op->CreateStreams({prev_4e, vid_4f, still_4e}) == 0, "T4f CreateStreams mode=2 3-stream ok");
            const uint64_t t1 = mono_ms();
            int epipe_cnt_4f = 0;
            for (int i = 0; i < 20; ++i) {
                if (op->CommitStreams(2, fps30) == -EPIPE) ++epipe_cnt_4f;
            }
            const uint64_t dt_4f = mono_ms() - t1;
            pthread_mutex_lock(&peer.mu);
            const uint32_t cfg_delta_4f = peer.configure_calls - cfg_before_4f;
            peer.inject_configure_epipe = false;
            pthread_mutex_unlock(&peer.mu);
            TCHECK(epipe_cnt_4f == 20 && cfg_delta_4f >= 1u && cfg_delta_4f <= 2u &&
                   dt_4f < 500ULL && op->cfg_epipe_breaker_hits() >= 19u,
                   "T4f same-sig -EPIPE x20 trips circuit breaker in <=2 calls and <500ms");
            printf("  [T4f] mode=2 streams=3 same-sig -EPIPE x20 -> cfg_calls=%u breaker_hits=%u dt=%llu ms\n",
                   cfg_delta_4f, op->cfg_epipe_breaker_hits(), static_cast<unsigned long long>(dt_4f));
            TCHECK(op->ReleaseStreams({1, 2, 3}) == 0, "T4f cleanup ok");
        }

        /* ==================== T5: Valid mode=2 Multi-Stream (Preview + Video/HiRecorder) ==================== */
        printf("=== [T5] Valid mode=2/12/24 -> 0x8004 (NEVER 0x9002), P010 Gate & Non-Regression ===\n");
        auto run_video_combo = [&](int32_t ohos_fmt, int32_t exp_hal_fmt, int32_t exp_hal_ds,
                                   const char *label) {
            StreamInfoLite sprev{};
            sprev.streamId_ = 10; sprev.width_ = 160; sprev.height_ = 120;
            sprev.format_ = ohos_fmt; sprev.intent_ = DIJUN_STREAM_INTENT_PREVIEW;
            StreamInfoLite svid{};
            svid.streamId_ = 11; svid.width_ = 160; svid.height_ = 120;
            svid.format_ = ohos_fmt; svid.intent_ = DIJUN_STREAM_INTENT_VIDEO;
            StreamInfoLite sstill{};
            sstill.streamId_ = 12; sstill.width_ = 320; sstill.height_ = 240;
            sstill.format_ = 2000; sstill.encodeType_ = 1; sstill.intent_ = DIJUN_STREAM_INTENT_STILL_CAPTURE;

            TCHECK(op->CreateStreams({sprev, svid, sstill}) == 0, label);
            MockSurfaceSink prev_sink, rec_sink;
            auto prev_st = op->FindStreamForTest(10);
            auto vid_st = op->FindStreamForTest(11);
            TCHECK(prev_st != nullptr && vid_st != nullptr, "T5 FindStreamForTest ok");
            if (prev_st && prev_st->producerClient) {
                prev_st->producerClient->AttachCustomTransport(&prev_sink, &g_mock_bp_ops);
            }
            if (vid_st && vid_st->producerClient) {
                vid_st->producerClient->AttachCustomTransport(&rec_sink, &g_mock_bp_ops);
            }

            pthread_mutex_lock(&peer.mu);
            const uint32_t cfg_before = peer.configure_calls;
            const uint32_t sid2_before = peer.proc_req_sid2_calls;
            pthread_mutex_unlock(&peer.mu);

            /* Immediately accepted even right after T4d storm! */
            TCHECK(op->CommitStreams(2, fps30) == 0, "T5 valid mode=2 3-stream CommitStreams ok");

            pthread_mutex_lock(&peer.mu);
            const uint32_t cfg_after = peer.configure_calls;
            const int32_t last_op = peer.last_op_mode;
            const auto sids = peer.last_cfg_sids;
            const auto fmts = peer.last_cfg_fmts;
            const auto dss = peer.last_cfg_ds;
            pthread_mutex_unlock(&peer.mu);

            TCHECK(cfg_after == cfg_before + 1u, "T5 valid mode=2 multi-stream bypassed storm guard immediately");
            TCHECK(last_op == static_cast<int32_t>(DIJUN_OS4_OPMODE_VIDEO_STD) &&
                   last_op != static_cast<int32_t>(DIJUN_OS4_OPMODE_SAT_MULTI_CAM),
                   "T5 rear mode=2 routes to 0x8004 VIDEO_STD (NEVER 0x9002)");
            TCHECK(sids.size() == 3u && sids[0] == 1 && sids[1] == 2 && sids[2] == 3,
                   "T5 ConfigureStreams carries Stream 1 (PREVIEW), 2 (VIDEO), 3 (STILL)");
            if (fmts.size() == 3u && dss.size() == 3u) {
                TCHECK(fmts[1] == exp_hal_fmt && dss[1] == exp_hal_ds, "T5 video stream format & dataspace match");
                TCHECK(fmts[2] == DIJUN_HAL_PIXEL_FMT_YCBCR_420_888,
                       "T5 rear 0x8004 STILL uses YCBCR_420_888 (non-SAT mode)");
            }

            CaptureInfoLite cap_p{}, cap_v{};
            cap_p.streamIds_ = {10};
            cap_v.streamIds_ = {11};
            TCHECK(op->Capture(201, cap_p, true) == 0 && op->Capture(202, cap_v, true) == 0,
                   "T5 Preview + Video(HiRecorder) streaming Capture subscribed");

            for (int w = 0; w < 300; ++w) {
                pthread_mutex_lock(&prev_sink.mu);
                const int pf = prev_sink.flush_count;
                pthread_mutex_unlock(&prev_sink.mu);
                pthread_mutex_lock(&rec_sink.mu);
                const int rf = rec_sink.flush_count;
                pthread_mutex_unlock(&rec_sink.mu);
                if (pf >= 3 && rf >= 3) break;
                usleep(10000u);
            }

            TCHECK(op->CancelCapture(202) == 0 && op->CancelCapture(201) == 0, "T5 CancelCapture ok");
            op->StopProducerIfEmptyOrForce(true);
            TCHECK(op->ReleaseStreams({10, 11, 12}) == 0, "T5 ReleaseStreams ok");

            pthread_mutex_lock(&prev_sink.mu);
            const int pf = prev_sink.flush_count;
            const bool pmono = prev_sink.pts_monotonic_ok;
            pthread_mutex_unlock(&prev_sink.mu);
            pthread_mutex_lock(&rec_sink.mu);
            const int rf = rec_sink.flush_count;
            const int32_t rfmt = rec_sink.last_req_fmt;
            const bool rmono = rec_sink.pts_monotonic_ok;
            pthread_mutex_unlock(&rec_sink.mu);
            pthread_mutex_lock(&peer.mu);
            const uint32_t sid2_delta = peer.proc_req_sid2_calls - sid2_before;
            pthread_mutex_unlock(&peer.mu);

            TCHECK(pf >= 3 && rf >= 3 && pmono && rmono && sid2_delta >= 3u,
                   "T5 Preview + HiRecorder both received >=3 monotonic frames routed via aidl_sid=2");
            if (ohos_fmt == 2001) {
                TCHECK(rfmt == DIJUN_PIXEL_FMT_YCBCR_P010, "T5 HiRecorder received YCBCR_P010 (35, never 36)");
            }
        };

        run_video_combo(24, DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, DIJUN_HAL_DATASPACE_BT709,
                        "T5a CreateStreams SDR mode=2");
        run_video_combo(2001, DIJUN_HAL_PIXEL_FMT_YCBCR_P010, DIJUN_HAL_DATASPACE_BT2020_HLG,
                        "T5b CreateStreams 0x8004+YCBCR_P010(2001) mode=2");

        /* T5d: Direct Os4AidlHalBackend invariant check: mode=2/9/12/20/24 NEVER yield 0x9002;
         * non-video modes (0/1/6) with hdr_vivid_p010=true NEVER transmit 0x36 (especially 0x9002+0x36=0). */
        {
            /* Verify ResolveHalOpMode & IsRearSatStillBlobOpMode single-source-of-truth matrix */
            for (uint32_t vmode : {2u, 9u, 12u, 20u, 24u}) {
                TCHECK(Os4AidlHalBackend::ResolveHalOpMode(false, 0u, vmode, true) == DIJUN_OS4_OPMODE_VIDEO_STD &&
                       !Os4AidlHalBackend::IsRearSatStillBlobOpMode(false, 0u, vmode, true) &&
                       Os4AidlHalBackend::ResolveHalOpMode(false, 0u, vmode, false) == DIJUN_OS4_OPMODE_VIDEO_STD &&
                       Os4AidlHalBackend::ResolveHalOpMode(false, 2u, vmode, true) == DIJUN_OS4_OPMODE_VIDEO_STD &&
                       Os4AidlHalBackend::ResolveHalOpMode(true, 1u, vmode, true) == DIJUN_OS4_OPMODE_VIDEO_STD &&
                       !Os4AidlHalBackend::IsRearSatStillBlobOpMode(true, 1u, vmode, true),
                       "T5d ResolveHalOpMode routes all video modes 2/9/12/20/24 to 0x8004 (never SAT BLOB)");
            }
            for (uint32_t hmode : {6u, 13u}) {
                TCHECK(Os4AidlHalBackend::ResolveHalOpMode(false, 0u, hmode, true) == DIJUN_OS4_OPMODE_HFR_SLOWMO &&
                       !Os4AidlHalBackend::IsRearSatStillBlobOpMode(false, 0u, hmode, true) &&
                       Os4AidlHalBackend::ResolveHalOpMode(true, 1u, hmode, true) == DIJUN_OS4_OPMODE_HFR_SLOWMO,
                       "T5d ResolveHalOpMode keeps 6/13 on 0x800D HFR_SLOWMO (never SAT BLOB)");
            }
            for (uint32_t pmode : {0u, 1u, 3u, 4u, 8u, 11u, 14u}) {
                TCHECK(Os4AidlHalBackend::ResolveHalOpMode(false, 0u, pmode, true) == DIJUN_OS4_OPMODE_SAT_MULTI_CAM &&
                       Os4AidlHalBackend::IsRearSatStillBlobOpMode(false, 0u, pmode, true) &&
                       Os4AidlHalBackend::ResolveHalOpMode(false, 0u, pmode, false) == DIJUN_OS4_OPMODE_NORMAL &&
                       !Os4AidlHalBackend::IsRearSatStillBlobOpMode(false, 0u, pmode, false) &&
                       Os4AidlHalBackend::ResolveHalOpMode(false, 2u, pmode, true) == DIJUN_OS4_OPMODE_NORMAL &&
                       !Os4AidlHalBackend::IsRearSatStillBlobOpMode(false, 2u, pmode, true) &&
                       Os4AidlHalBackend::ResolveHalOpMode(true, 1u, pmode, true) == DIJUN_OS4_OPMODE_NORMAL &&
                       !Os4AidlHalBackend::IsRearSatStillBlobOpMode(true, 1u, pmode, true),
                       "T5d ResolveHalOpMode preserves rear logical SAT 0x9002 only when enabled on sid=0");
            }

            struct dijun_aidl_hal_stream_info hinfo[DIJUN_AIDL_MAX_STREAMS];
            size_t hcnt = 0u;
            for (uint32_t vmode : {2u, 9u, 12u, 20u, 24u}) {
                TCHECK(router.aidl_backend().ConfigureStreams(
                           0u, 1920u, 1080u, 24, 1920u, 1080u, 24, 4096u, 1888u,
                           vmode, false, hinfo, 4u, &hcnt) == 0,
                       "T5d video opMode ConfigureStreams ok");
                pthread_mutex_lock(&peer.mu);
                const int32_t opm = peer.last_op_mode;
                const auto vfmts = peer.last_cfg_fmts;
                pthread_mutex_unlock(&peer.mu);
                TCHECK(opm == static_cast<int32_t>(DIJUN_OS4_OPMODE_VIDEO_STD) &&
                       opm != static_cast<int32_t>(DIJUN_OS4_OPMODE_SAT_MULTI_CAM) &&
                       vfmts.size() == 3u && vfmts[2] == DIJUN_HAL_PIXEL_FMT_YCBCR_420_888,
                       "T5d mode=2/9/12/20/24 strictly routes to 0x8004 + Stream 3 0x23 (NEVER 0x9002)");
            }
            for (uint32_t nvmode : {0u, 1u, 6u}) {
                TCHECK(router.aidl_backend().ConfigureStreams(
                           0u, 1920u, 1080u, 2001, 1920u, 1080u, 2001, 4096u, 3072u,
                           nvmode, true, hinfo, 4u, &hcnt) == 0,
                       "T5d non-video opMode + p010=true safely falls back to SDR");
                pthread_mutex_lock(&peer.mu);
                const int32_t opm = peer.last_op_mode;
                const auto nfmts = peer.last_cfg_fmts;
                const uint32_t bad_hits = peer.forbid_0x9002_p010_hits;
                pthread_mutex_unlock(&peer.mu);
                bool any_p010 = false;
                for (int32_t f : nfmts) {
                    if (f == DIJUN_HAL_PIXEL_FMT_YCBCR_P010) any_p010 = true;
                }
                TCHECK(!any_p010 && bad_hits == 0u,
                       "T5d non-video opMode (incl 0x9002) NEVER emits 0x36 YCBCR_P010");
                if (nvmode == 1u) {
                    TCHECK(opm == static_cast<int32_t>(DIJUN_OS4_OPMODE_SAT_MULTI_CAM),
                           "T5d rear photo mode=1 preserves 0x9002 SAT");
                }
            }
        }

        /* T5e: R2 P0/P1 Regression — video snapshot CaptureStill() in mode=2/9/12/20/24
         * MUST reuse Stream 3 (0x23) with ConfigureStreams delta == 0 and ZERO sdk.enabled=1,
         * while mode=1 (PHOTO) preserves 0x9002 + 0x21 BLOB + sdk.enabled=1.
         * Also verify daemon CommitStreams handles mode=9/20 multi-stream and missing-Video guard. */
        printf("=== [T5e] R2 P0/P1: Video Snapshot Zero-Reconfig (2/9/12/20/24) & sdk.enabled Isolation ===\n");
        {
            /* Daemon-level consistency: mode=9/20 3-stream route to 0x8004, missing-Video dedupes */
            StreamInfoLite sp9{}, sv9{}, ss9{};
            sp9.streamId_ = 30; sp9.width_ = 160; sp9.height_ = 120; sp9.format_ = 24; sp9.intent_ = DIJUN_STREAM_INTENT_PREVIEW;
            sv9.streamId_ = 31; sv9.width_ = 160; sv9.height_ = 120; sv9.format_ = 24; sv9.intent_ = DIJUN_STREAM_INTENT_VIDEO;
            ss9.streamId_ = 32; ss9.width_ = 320; ss9.height_ = 240; ss9.format_ = 2000; ss9.encodeType_ = 1; ss9.intent_ = DIJUN_STREAM_INTENT_STILL_CAPTURE;
            for (int32_t vm : {9, 20}) {
                TCHECK(op->CreateStreams({sp9, sv9, ss9}) == 0 && op->CommitStreams(vm, fps30) == 0,
                       "T5e daemon CommitStreams mode=9/20 3-stream ok");
                pthread_mutex_lock(&peer.mu);
                const int32_t dm_op = peer.last_op_mode;
                const auto dm_fmts = peer.last_cfg_fmts;
                pthread_mutex_unlock(&peer.mu);
                TCHECK(dm_op == static_cast<int32_t>(DIJUN_OS4_OPMODE_VIDEO_STD) &&
                       dm_fmts.size() == 3u && dm_fmts[2] == DIJUN_HAL_PIXEL_FMT_YCBCR_420_888,
                       "T5e daemon mode=9/20 routes to 0x8004 + Stream 3 0x23");
                TCHECK(op->ReleaseStreams({30, 31, 32}) == 0, "T5e daemon 3-stream release ok");
            }
            /* Missing-Video storm guard parity on mode=9 */
            pthread_mutex_lock(&peer.mu);
            const uint32_t cfg_before_m9_storm = peer.configure_calls;
            pthread_mutex_unlock(&peer.mu);
            TCHECK(op->CreateStreams({sp9, ss9}) == 0, "T5e mode=9 missing-Video CreateStreams ok");
            int m9_ok = 0;
            for (int i = 0; i < 10; ++i) {
                if (op->CommitStreams(9, fps30) == 0) ++m9_ok;
            }
            pthread_mutex_lock(&peer.mu);
            const uint32_t cfg_delta_m9_storm = peer.configure_calls - cfg_before_m9_storm;
            pthread_mutex_unlock(&peer.mu);
            TCHECK(m9_ok == 10 && cfg_delta_m9_storm == 1u,
                   "T5e mode=9 missing-Video repeated CommitStreams deduped to 1 ConfigureStreams");
            TCHECK(op->ReleaseStreams({30, 32}) == 0, "T5e mode=9 storm cleanup ok");

            /* Fresh backend with com.xiaomi.camera.sdk.enabled advertised by provider */
            TrackBMockPeer sdk_peer;
            Os4AidlHalBackend sb;
            sdk_peer.backend = &sb;
            sdk_peer.expose_sdk_vtag = true;
            auto smops = make_track_b_mock_ops();
            auto slops = make_ok_lease_ops();
            sb.SetTransportOps(&smops, &sdk_peer);
            sb.SetLeaseOps(&slops, nullptr);
            struct dijun_aidl_backend_cfg scfg{};
            Os4AidlHalBackend::InitDefaultConfig(&scfg);
            TCHECK(sb.Init(&scfg) == 0, "T5e sdk-vtag backend Init ok");

            const uint32_t vw = 160u, vh = 120u, cw = 320u, ch = 240u, cstride = 512u;
            const size_t yuv_bytes = static_cast<size_t>(cstride) * (ch + ch / 2u);
            const size_t blob_buf_bytes = 4u * 1024u * 1024u;
            int ymfd = make_memfd("t5e_vid_snap_yuv", yuv_bytes);
            int bmfd = make_memfd("t5e_photo_blob", blob_buf_bytes);
            void *ymap = mmap(nullptr, yuv_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, ymfd, 0);
            void *bmap = mmap(nullptr, blob_buf_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, bmfd, 0);
            TCHECK(ymfd >= 0 && bmfd >= 0 && ymap != MAP_FAILED && bmap != MAP_FAILED, "T5e memfd/mmap ok");

            struct dijun_aidl_hal_stream_info hinfo[DIJUN_AIDL_MAX_STREAMS];
            size_t hcnt = 0u;
            for (uint32_t vmode : {2u, 9u, 12u, 20u, 24u}) {
                TCHECK(sb.ConfigureStreams(0u, vw, vh, 24, vw, vh, 24, cw, ch,
                                           vmode, false, hinfo, 4u, &hcnt) == 0,
                       "T5e ConfigureStreams 3-stream video ok");
                pthread_mutex_lock(&sdk_peer.mu);
                const uint32_t cfg_before = sdk_peer.configure_calls;
                const uint32_t still_before = sdk_peer.still_req_calls;
                const uint32_t vid_before = sdk_peer.proc_req_sid2_calls;
                const int32_t opm = sdk_peer.last_op_mode;
                const bool sess_sdk = sdk_peer.last_sess_had_sdk_enabled;
                const auto vfmts = sdk_peer.last_cfg_fmts;
                pthread_mutex_unlock(&sdk_peer.mu);
                TCHECK(opm == static_cast<int32_t>(DIJUN_OS4_OPMODE_VIDEO_STD) &&
                       vfmts.size() == 3u && vfmts[2] == DIJUN_HAL_PIXEL_FMT_YCBCR_420_888 &&
                       !sess_sdk,
                       "T5e video mode=2/9/12/20/24 uses 0x8004 + Stream 3 0x23 + ZERO session sdk.enabled");

                struct dijun_isp_render_params rp{};
                rp.sensor_id = 0u;
                rp.frame_number = 500u + vmode;
                rp.width = cw;
                rp.height = ch;
                rp.stride = cstride;
                struct dijun_cam_settings vset{};
                vset.operation_mode = vmode;
                size_t blen = 999u;
                const int crc = sb.CaptureStill(
                    DIJUN_AIDL_STILL_NV12_JPEG, &rp, ymfd, static_cast<uint8_t *>(ymap), yuv_bytes,
                    0u, &vset, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &blen);
                pthread_mutex_lock(&sdk_peer.mu);
                const uint32_t cfg_delta = sdk_peer.configure_calls - cfg_before;
                const uint32_t still_delta = sdk_peer.still_req_calls - still_before;
                const uint32_t vid_delta = sdk_peer.proc_req_sid2_calls - vid_before;
                const bool req_sdk = sdk_peer.last_req_had_sdk_enabled;
                pthread_mutex_unlock(&sdk_peer.mu);
                struct dijun_aidl_backend_diag sd{};
                sb.GetDiag(&sd);
                TCHECK(crc == 0 && blen == 0u && cfg_delta == 0u && still_delta == 0u && vid_delta == 1u &&
                       !req_sdk && !sd.sdk_sync_snapshot_enabled &&
                       sd.active_op_mode == DIJUN_OS4_OPMODE_VIDEO_STD &&
                       sd.last_still_stream_format == DIJUN_HAL_PIXEL_FMT_YCBCR_420_888 &&
                       sd.still_yuv_stride_rejects == 0u,
                       "T5e b000039 cold-start CaptureStill in 0x8004 pulls streamId:2 (ZERO bare streamId:3 rc=-5, cfg_delta==0, zero sdk.enabled)");
            }

            /* Positive control: rear mode=1 (PHOTO) keeps 0x9002 + 0x21 BLOB + sdk.enabled=1 */
            TCHECK(sb.ConfigureStreams(0u, vw, vh, 24, 0u, 0u, 0, cw, ch,
                                       1u, false, hinfo, 4u, &hcnt) == 0,
                   "T5e ConfigureStreams rear mode=1 PHOTO ok");
            pthread_mutex_lock(&sdk_peer.mu);
            const uint32_t p_cfg_before = sdk_peer.configure_calls;
            const int32_t p_opm = sdk_peer.last_op_mode;
            const bool p_sess_sdk = sdk_peer.last_sess_had_sdk_enabled;
            const uint8_t p_sess_sdk_val = sdk_peer.last_sess_sdk_enabled_val;
            const auto p_fmts = sdk_peer.last_cfg_fmts;
            pthread_mutex_unlock(&sdk_peer.mu);
            struct dijun_isp_render_params prp{};
            prp.sensor_id = 0u;
            prp.frame_number = 601u;
            prp.width = cw;
            prp.height = ch;
            prp.stride = cstride;
            struct dijun_cam_settings pset{};
            pset.operation_mode = 1u;
            size_t pblen = 0u;
            const int prc = sb.CaptureStill(
                DIJUN_AIDL_STILL_NV12_JPEG, &prp, bmfd, static_cast<uint8_t *>(bmap), blob_buf_bytes,
                0u, &pset, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &pblen);
            pthread_mutex_lock(&sdk_peer.mu);
            const uint32_t p_cfg_delta = sdk_peer.configure_calls - p_cfg_before;
            const bool p_req_sdk = sdk_peer.last_req_had_sdk_enabled;
            const uint8_t p_req_sdk_val = sdk_peer.last_req_sdk_enabled_val;
            pthread_mutex_unlock(&sdk_peer.mu);
            struct dijun_aidl_backend_diag psd{};
            sb.GetDiag(&psd);
            TCHECK(p_opm == static_cast<int32_t>(DIJUN_OS4_OPMODE_SAT_MULTI_CAM) &&
                   p_fmts.size() == 2u && p_fmts[1] == DIJUN_HAL_PIXEL_FMT_BLOB &&
                   p_sess_sdk && p_sess_sdk_val == 1u &&
                   prc == 0 && pblen >= 64u && p_cfg_delta == 0u &&
                   p_req_sdk && p_req_sdk_val == 1u && psd.sdk_sync_snapshot_enabled,
                   "T5e rear mode=1 PHOTO preserves 0x9002 + 0x21 BLOB + sdk.enabled=1 with cfg_delta==0");

            if (ymap != MAP_FAILED) munmap(ymap, yuv_bytes);
            if (bmap != MAP_FAILED) munmap(bmap, blob_buf_bytes);
            if (ymfd >= 0) close(ymfd);
            if (bmfd >= 0) close(bmfd);
            sb.Shutdown();
            sdk_peer.Cleanup();
        }

        /* T5c: Photo mode=0/1 + rear 0x21 BLOB + front switch non-regression */
        StreamInfoLite pprev{}, pstill{};
        pprev.streamId_ = 1; pprev.width_ = 160; pprev.height_ = 120;
        pprev.format_ = 24; pprev.intent_ = DIJUN_STREAM_INTENT_PREVIEW;
        pstill.streamId_ = 3; pstill.width_ = 320; pstill.height_ = 240;
        pstill.format_ = 2000; pstill.encodeType_ = 1; pstill.intent_ = DIJUN_STREAM_INTENT_STILL_CAPTURE;
        TCHECK(op->CreateStreams({pprev, pstill}) == 0, "T5c photo CreateStreams ok");
        TCHECK(op->CommitStreams(1, fps30) == 0, "T5c photo mode=1 CommitStreams ok");
        pthread_mutex_lock(&peer.mu);
        const auto pfmts = peer.last_cfg_fmts;
        pthread_mutex_unlock(&peer.mu);
        TCHECK(pfmts.size() == 2u && pfmts[1] == DIJUN_HAL_PIXEL_FMT_BLOB,
               "T5c photo mode=1 preserves 0x21 BLOB still stream (Track A intact)");
        TCHECK(op->ReleaseStreams({1, 3}) == 0, "T5c release ok");
        TCHECK(dev->Close() == 0, "T5c rear Close ok");

        /* Switch rear -> front -> rear cleanly */
        sptr<HdiBase> fdev_b, fop_b;
        TCHECK(host.OpenCamera("device/1", nullptr, fdev_b) == 0 && fdev_b.GetRefPtr() != nullptr, "T5c front open ok");
        auto *fdev = static_cast<DijunCameraDeviceImpl *>(fdev_b.GetRefPtr());
        TCHECK(fdev->GetStreamOperator(nullptr, fop_b) == 0 && fop_b.GetRefPtr() != nullptr, "T5c front op ok");
        auto *fop = static_cast<DijunStreamOperatorImpl *>(fop_b.GetRefPtr());
        TCHECK(fop->CreateStreams({pprev, pstill}) == 0 && fop->CommitStreams(0, fps30) == 0,
               "T5c front mode=0 CommitStreams ok");
        pthread_mutex_lock(&peer.mu);
        const auto ffmts = peer.last_cfg_fmts;
        pthread_mutex_unlock(&peer.mu);
        TCHECK(ffmts.size() == 2u && ffmts[1] == DIJUN_HAL_PIXEL_FMT_YCBCR_420_888,
               "T5c front mode=0 preserves 0x23 YCBCR_420_888 still stream");
        TCHECK(fop->ReleaseStreams({1, 3}) == 0 && fdev->Close() == 0, "T5c front close ok");

        /* T5f (b000040 R2 P1-2): Live E2E front mixed PREVIEW+VIDEO (is_video_sub=true on both)
         * MUST keep PREVIEW unrotated (dx=+1, dy=+3 mod 128), rotate VIDEO 180 deg (dx=-1, dy=-3 mod 128),
         * AND rotate CancelCapture trailing video frame 180 deg; rear VIDEO stays 0 deg unrotated. */
        auto check_y_grad = [](const MockSurfaceSink &s, int exp_dx, int exp_dy) -> bool {
            if (s.last_w < 8 || s.last_h < 8 || s.last_stride < s.last_w) return false;
            const size_t y_sz = static_cast<size_t>(s.last_stride) * static_cast<size_t>(s.last_h);
            if (s.last_y_bytes.size() < y_sz) return false;
            int p00 = s.last_y_bytes[0];
            int p10 = s.last_y_bytes[1];
            int p01 = s.last_y_bytes[static_cast<size_t>(s.last_stride)];
            int dx = (p10 - p00 + 128) & 127;
            int dy = (p01 - p00 + 128) & 127;
            return dx == ((exp_dx + 128) & 127) && dy == ((exp_dy + 128) & 127);
        };
        {
            sptr<HdiBase> fdev2_b, fop2_b;
            TCHECK(host.OpenCamera("device/1", nullptr, fdev2_b) == 0 && fdev2_b.GetRefPtr() != nullptr, "T5f front open ok");
            auto *fdev2 = static_cast<DijunCameraDeviceImpl *>(fdev2_b.GetRefPtr());
            TCHECK(fdev2->GetStreamOperator(nullptr, fop2_b) == 0 && fop2_b.GetRefPtr() != nullptr, "T5f front op ok");
            auto *fop2 = static_cast<DijunStreamOperatorImpl *>(fop2_b.GetRefPtr());

            StreamInfoLite mp{}, mv{}, ms{};
            mp.streamId_ = 20; mp.width_ = 160; mp.height_ = 120; mp.format_ = 24; mp.intent_ = DIJUN_STREAM_INTENT_PREVIEW;
            mv.streamId_ = 21; mv.width_ = 160; mv.height_ = 120; mv.format_ = 24; mv.intent_ = DIJUN_STREAM_INTENT_VIDEO;
            ms.streamId_ = 22; ms.width_ = 320; ms.height_ = 240; ms.format_ = 2000; ms.encodeType_ = 1; ms.intent_ = DIJUN_STREAM_INTENT_STILL_CAPTURE;
            TCHECK(fop2->CreateStreams({mp, mv, ms}) == 0, "T5f front mixed CreateStreams ok");
            MockSurfaceSink fprev_sink, fvid_sink;
            auto fpst = fop2->FindStreamForTest(20);
            auto fvst = fop2->FindStreamForTest(21);
            if (fpst && fpst->producerClient) fpst->producerClient->AttachCustomTransport(&fprev_sink, &g_mock_bp_ops);
            if (fvst && fvst->producerClient) fvst->producerClient->AttachCustomTransport(&fvid_sink, &g_mock_bp_ops);
            TCHECK(fop2->CommitStreams(2, fps30) == 0, "T5f front mixed CommitStreams ok");

            CaptureInfoLite mix_cap{};
            mix_cap.streamIds_ = {20, 21}; /* bundled PREVIEW + VIDEO -> sub.is_video_sub == true! */
            TCHECK(fop2->Capture(301, mix_cap, true) == 0, "T5f front mixed Capture ok");
            for (int w = 0; w < 300; ++w) {
                pthread_mutex_lock(&fprev_sink.mu);
                int pf = fprev_sink.flush_count;
                pthread_mutex_unlock(&fprev_sink.mu);
                pthread_mutex_lock(&fvid_sink.mu);
                int vf = fvid_sink.flush_count;
                pthread_mutex_unlock(&fvid_sink.mu);
                if (pf >= 3 && vf >= 3) break;
                usleep(10000u);
            }
            pthread_mutex_lock(&fprev_sink.mu);
            bool fprev_0deg = (fprev_sink.flush_count >= 3) && check_y_grad(fprev_sink, +1, +3);
            pthread_mutex_unlock(&fprev_sink.mu);
            pthread_mutex_lock(&fvid_sink.mu);
            bool fvid_180deg = (fvid_sink.flush_count >= 3) && check_y_grad(fvid_sink, -1, -3);
            int fvid_before_cancel = fvid_sink.flush_count;
            pthread_mutex_unlock(&fvid_sink.mu);
            TCHECK(fprev_0deg, "T5f front mixed PREVIEW stays 0 deg unrotated even when sub.is_video_sub==true");
            TCHECK(fvid_180deg, "T5f front mixed VIDEO is rotated 180 deg");

            TCHECK(fop2->CancelCapture(301) == 0, "T5f front CancelCapture ok");
            pthread_mutex_lock(&fvid_sink.mu);
            bool fvid_tail_sent = (fvid_sink.flush_count > fvid_before_cancel);
            bool fvid_tail_180deg = check_y_grad(fvid_sink, -1, -3);
            pthread_mutex_unlock(&fvid_sink.mu);
            TCHECK(fvid_tail_sent && fvid_tail_180deg,
                   "T5f front CancelCapture trailing VIDEO frame is delivered and rotated 180 deg");
            fop2->StopProducerIfEmptyOrForce(true);
            TCHECK(fop2->ReleaseStreams({20, 21, 22}) == 0 && fdev2->Close() == 0, "T5f front close ok");

            /* Rear mixed PREVIEW+VIDEO + CancelCapture trailing frame MUST stay 0 deg */
            sptr<HdiBase> rdev2_b, rop2_b;
            TCHECK(host.OpenCamera("device/0", nullptr, rdev2_b) == 0 && rdev2_b.GetRefPtr() != nullptr, "T5f rear open ok");
            auto *rdev2 = static_cast<DijunCameraDeviceImpl *>(rdev2_b.GetRefPtr());
            TCHECK(rdev2->GetStreamOperator(nullptr, rop2_b) == 0 && rop2_b.GetRefPtr() != nullptr, "T5f rear op ok");
            auto *rop2 = static_cast<DijunStreamOperatorImpl *>(rop2_b.GetRefPtr());
            TCHECK(rop2->CreateStreams({mp, mv, ms}) == 0, "T5f rear mixed CreateStreams ok");
            MockSurfaceSink rprev_sink, rvid_sink;
            auto rpst = rop2->FindStreamForTest(20);
            auto rvst = rop2->FindStreamForTest(21);
            if (rpst && rpst->producerClient) rpst->producerClient->AttachCustomTransport(&rprev_sink, &g_mock_bp_ops);
            if (rvst && rvst->producerClient) rvst->producerClient->AttachCustomTransport(&rvid_sink, &g_mock_bp_ops);
            TCHECK(rop2->CommitStreams(2, fps30) == 0, "T5f rear mixed CommitStreams ok");
            TCHECK(rop2->Capture(302, mix_cap, true) == 0, "T5f rear mixed Capture ok");
            for (int w = 0; w < 300; ++w) {
                pthread_mutex_lock(&rvid_sink.mu);
                int vf = rvid_sink.flush_count;
                pthread_mutex_unlock(&rvid_sink.mu);
                if (vf >= 3) break;
                usleep(10000u);
            }
            pthread_mutex_lock(&rvid_sink.mu);
            int rvid_before_cancel = rvid_sink.flush_count;
            bool rvid_0deg = (rvid_before_cancel >= 3) && check_y_grad(rvid_sink, +1, +3);
            pthread_mutex_unlock(&rvid_sink.mu);
            TCHECK(rop2->CancelCapture(302) == 0, "T5f rear CancelCapture ok");
            pthread_mutex_lock(&rvid_sink.mu);
            bool rvid_tail_0deg = (rvid_sink.flush_count > rvid_before_cancel) && check_y_grad(rvid_sink, +1, +3);
            pthread_mutex_unlock(&rvid_sink.mu);
            TCHECK(rvid_0deg && rvid_tail_0deg, "T5f rear VIDEO and CancelCapture tail stay 0 deg unrotated");
            rop2->StopProducerIfEmptyOrForce(true);
            TCHECK(rop2->ReleaseStreams({20, 21, 22}) == 0 && rdev2->Close() == 0, "T5f rear close ok");
            printf("  [T5f] front_mix_prev=0deg front_mix_vid=180deg front_tail=180deg rear_vid=0deg rear_tail=0deg\n");
        }

        TCHECK(host.EntireCloseDevice() == 0, "T5c EntireCloseDevice ok");
    }

    cli.Disconnect();
    runner.Stop();
    router.Shutdown();
    peer.Cleanup();
    unlink(conf_path.c_str());
    unlink(diag_path.c_str());
    unlink(active_state.c_str());
    unsetenv("DIJUN_CAM_SOCKET");
    unsetenv("DIJUN_CAM_AIDL_DIAG_PATH");
    unsetenv("DIJUN_CAMERA_ACTIVE_STATE_PATH");
    unsetenv("DIJUN_CAM_ATTACH_WAIT_MS");
}

void run_t6_video_0x8004_pipeline_and_warm_snapshot(const std::string &scratch)
{
    printf("=== [T6] b000039 Track B: 0x8004 streamId:2 4-in-flight 33ms 60f Pipeline & Warm Video Snapshot JPEG ===\n");
    (void)scratch;

    TrackBMockPeer peer;
    Os4AidlHalBackend b;
    peer.backend = &b;
    auto mops = make_track_b_mock_ops();
    auto lops = make_ok_lease_ops();
    b.SetTransportOps(&mops, &peer);
    b.SetLeaseOps(&lops, nullptr);

    struct dijun_aidl_backend_cfg cfg{};
    Os4AidlHalBackend::InitDefaultConfig(&cfg);
    cfg.preview_pipeline_depth = 0u; /* auto 4 when pool >= 6 */
    TCHECK(b.Init(&cfg) == 0, "T6 Init ok");

    const uint32_t vw = 160u, vh = 120u, vstride = 256u;
    const size_t vbytes = static_cast<size_t>(vstride) * (vh + vh / 2u);
    int vmfd = make_memfd("t6_vid_pipe", vbytes);
    void *vmap = mmap(nullptr, vbytes, PROT_READ | PROT_WRITE, MAP_SHARED, vmfd, 0);
    TCHECK(vmfd >= 0 && vmap != MAP_FAILED, "T6 video memfd ok");

    const uint32_t sw = 320u, sh = 180u, sstride = 512u;
    const size_t sbytes = static_cast<size_t>(sstride) * (sh + sh / 2u);
    int smfd = make_memfd("t6_vid_snap", sbytes);
    void *smap = mmap(nullptr, sbytes, PROT_READ | PROT_WRITE, MAP_SHARED, smfd, 0);
    TCHECK(smfd >= 0 && smap != MAP_FAILED, "T6 snap memfd ok");

    struct dijun_aidl_hal_stream_info hinfo[DIJUN_AIDL_MAX_STREAMS];
    size_t hcnt = 0u;
    TCHECK(b.ConfigureStreams(0u, vw, vh, 24, vw, vh, 24, sw, sh,
                              2u /* VIDEO */, false, hinfo, 4u, &hcnt) == 0,
           "T6 ConfigureStreams 0x8004 3-stream ok");

    /* Verify streamId:2 pool has >= 6 slots allocated */
    size_t sid2_slots = 0u;
    pthread_mutex_lock(&peer.mu);
    for (const auto &a : peer.allocs) {
        if (a.w == vw && a.h == vh && a.fmt == DIJUN_HAL_PIXEL_FMT_YCBCR_420_888) {
            ++sid2_slots;
        }
    }
    pthread_mutex_unlock(&peer.mu);
    TCHECK(sid2_slots >= 12u, "T6 both preview(6) and video streamId:2(>=6) allocated full 6-slot pools");

    struct dijun_cam_settings vset{};
    vset.operation_mode = 2u;
    vset.capture_intent = 3u;
    vset.ae_mode = 1u;
    vset.af_mode = 4u;
    vset.awb_mode = 1u;
    vset.fps_min = 30;
    vset.fps_max = 30;

    peer.StartAsyncVideoWorker(33u);

    const uint64_t t0_ns = TrackBMockPeer::MonoNsNow();
    uint32_t ok_frames = 0u;
    uint32_t snap_rc_ok = 0u;
    uint32_t snap_cfg_delta = 999u;
    uint32_t snap_still_delta = 999u;
    uint32_t snap_vid_delta = 999u;
    bool snap_jpeg_ok = false;

    for (uint32_t fn = 1u; fn <= 60u; ++fn) {
        uint32_t nproc = 0u;
        int rc = b.SubmitCaptureRequestEx(
            fn, DIJUN_AIDL_STREAM_VIDEO, vmfd, vw, vh, vstride,
            DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, &vset, 1500u, &nproc, nullptr);
        if (rc == 0) ++ok_frames;

        if (fn == 30u) {
            /* Mid-recording warm video snapshot: ZERO reconfig, ZERO bare streamId:3, ZERO video drop! */
            pthread_mutex_lock(&peer.mu);
            const uint32_t cb = peer.configure_calls;
            const uint32_t sb_cnt = peer.still_req_calls;
            const uint32_t vb = peer.proc_req_sid2_calls;
            pthread_mutex_unlock(&peer.mu);

            struct dijun_isp_render_params srp{};
            srp.sensor_id = 0u;
            srp.frame_number = 900u;
            srp.width = sw;
            srp.height = sh;
            srp.stride = sstride;
            size_t blen = 0u;
            int crc = b.CaptureStill(
                DIJUN_AIDL_STILL_NV12_JPEG, &srp, smfd, static_cast<uint8_t *>(smap), sbytes,
                0u, &vset, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &blen);

            pthread_mutex_lock(&peer.mu);
            snap_cfg_delta = peer.configure_calls - cb;
            snap_still_delta = peer.still_req_calls - sb_cnt;
            snap_vid_delta = peer.proc_req_sid2_calls - vb;
            pthread_mutex_unlock(&peer.mu);

            if (crc == 0 && blen == 0u) {
                snap_rc_ok = 1u;
                std::vector<uint8_t> jpg(sbytes + 65536u);
                size_t jlen = 0u;
                struct dijun_jpeg_exif_info exif{};
                exif.orientation_deg = 90;
                exif.sensor_id = 0u;
                exif.exposure_us = 10000u;
                exif.iso_speed = 100u;
                exif.focal_length_x100 = 670u;
                exif.focal_35mm = 24u;
                if (dijun_nv12_encode_jpeg_with_exif(
                        static_cast<const uint8_t *>(smap), sw, sh, sstride, 92u,
                        &exif, jpg.data(), jpg.size(), &jlen) == 0 && jlen >= 64u) {
                    uint32_t sof_w = 0u, sof_h = 0u;
                    uint8_t has_ori = 0u, has_fl = 0u, has_fl35 = 0u;
                    if (dijun_jpeg_extract_blob_payload(jpg.data(), jlen, nullptr, nullptr, &sof_w, &sof_h) == 0 &&
                        sof_w == sw && sof_h == sh &&
                        dijun_jpeg_inspect_exif(jpg.data(), jlen, &has_ori, &has_fl, &has_fl35) == 0 &&
                        has_ori != 0u && has_fl != 0u) {
                        snap_jpeg_ok = true;
                    }
                }
            }
        }
    }
    const uint64_t elapsed_ms = (TrackBMockPeer::MonoNsNow() - t0_ns) / 1000000ULL;
    const double avg_dt_ms = static_cast<double>(elapsed_ms) / 60.0;
    const double eff_fps = (elapsed_ms > 0ULL) ? (60000.0 / static_cast<double>(elapsed_ms)) : 0.0;

    pthread_mutex_lock(&peer.mu);
    const uint32_t mock_peak = peer.inflight_sid2_peak;
    pthread_mutex_unlock(&peer.mu);
    struct dijun_aidl_backend_diag d{};
    b.GetDiag(&d);

    printf("  [T6] 0x8004 60f: ok=%u elapsed=%llums avg_dt=%.2fms fps=%.2f pipe_depth=%u mock_peak=%u snap_ok=%u cfg_d=%u still_d=%u vid_d=%u\n",
           ok_frames, static_cast<unsigned long long>(elapsed_ms), avg_dt_ms, eff_fps,
           d.preview_inflight_peak, mock_peak, snap_rc_ok, snap_cfg_delta, snap_still_delta, snap_vid_delta);

    TCHECK(ok_frames == 60u, "T6 all 60 frames on 0x8004 streamId:2 succeeded");
    TCHECK(d.preview_inflight_peak >= 3u && mock_peak >= 3u,
           "T6 streamId:2 async pipeline achieved inflight depth >= 3");
    TCHECK(avg_dt_ms <= 36.0 && eff_fps >= 27.0,
           "T6 streamId:2 sustained >= 27 fps (avg_dt <= 36ms) under 33ms sensor cadence");
    TCHECK(snap_rc_ok == 1u && snap_cfg_delta == 0u && snap_still_delta == 0u && snap_vid_delta == 0u,
           "T6 warm video snapshot succeeded with zero ConfigureStreams, zero bare streamId:3, zero extra proc_req");
    TCHECK(snap_jpeg_ok,
           "T6 warm video snapshot encoded valid JPEG with matching SOF0 320x180 and EXIF tags");

    if (vmap != MAP_FAILED) munmap(vmap, vbytes);
    if (smap != MAP_FAILED) munmap(smap, sbytes);
    if (vmfd >= 0) close(vmfd);
    if (smfd >= 0) close(smfd);
    b.Shutdown();
    peer.Cleanup();
}

void run_t7_b000040_q5_video_profiles_and_60fps_guard(const std::string &prof_path)
{
    printf("=== [T7] b000040 Q5-1/Q5-2 CameraProfiles.json Full-Video 2336x1080 Removal & 16:9 60fps Preservation ===\n");
    std::string raw;
    JVal root;
    TCHECK(load_json_file(prof_path, raw, root), "T7 load CameraProfiles.json ok");
    const JVal *caps = root.get("cameraCapability");
    TCHECK(caps && caps->type == JVal::J_ARR && caps->arr.size() >= 2u, "T7 cameraCapability valid");

    uint32_t bad_2336_vid_hits = 0u;
    bool rear_def_1080p60 = false, rear_def_4k60 = false;
    bool front_def_1080p60 = false, front_def_4k60 = false;
    if (caps && caps->type == JVal::J_ARR) {
        for (const auto &cc : caps->arr) {
            const int cam_type = static_cast<int>(cc.get("cameraType")->num);
            const JVal &td = cc.get("cameraTypeData")->arr[0];
            const JVal *def = td.get("defaultData");
            if (def) {
                for (const char *vk : {"videoProfiles", "videoPreviewProfiles"}) {
                    const JVal *arr = def->get(vk);
                    if (!arr || arr->type != JVal::J_ARR) continue;
                    for (const auto &it : arr->arr) {
                        const int w = static_cast<int>(it.get("profileWidth")->num);
                        const int h = static_cast<int>(it.get("profileHeight")->num);
                        if (w == 2336 && h == 1080) ++bad_2336_vid_hits;
                        if (strcmp(vk, "videoProfiles") == 0) {
                            const JVal *fpsa = it.get("frameRateArray");
                            bool has60 = false;
                            if (fpsa && fpsa->type == JVal::J_ARR) {
                                for (const auto &fr : fpsa->arr) {
                                    if (static_cast<int>(fr.num) == 60) has60 = true;
                                }
                            }
                            if (cam_type == 1 && w == 1920 && h == 1080 && has60) rear_def_1080p60 = true;
                            if (cam_type == 1 && w == 3840 && h == 2160 && has60) rear_def_4k60 = true;
                            if (cam_type == 2 && w == 1920 && h == 1080 && has60) front_def_1080p60 = true;
                            if (cam_type == 2 && w == 3840 && h == 2160 && has60) front_def_4k60 = true;
                        }
                    }
                }
            }
            const JVal *fsd = td.get("foldStateData");
            if (fsd && fsd->type == JVal::J_ARR) {
                for (const auto &fs : fsd->arr) {
                    const std::string mn = fs.get("modeName")->s;
                    if (mn == "SLOW-MO") continue; /* preserves legacy SLOW-MO idx=3 contract */
                    const JVal *md = fs.get("modeData");
                    if (!md) continue;
                    for (const char *vk : {"videoProfiles", "videoPreviewProfiles"}) {
                        const JVal *arr = md->get(vk);
                        if (!arr || arr->type != JVal::J_ARR) continue;
                        for (const auto &it : arr->arr) {
                            const int w = static_cast<int>(it.get("profileWidth")->num);
                            const int h = static_cast<int>(it.get("profileHeight")->num);
                            if (w == 2336 && h == 1080) ++bad_2336_vid_hits;
                        }
                    }
                }
            }
        }
    }
    TCHECK(bad_2336_vid_hits == 0u, "T7 CameraProfiles.json has zero 2336x1080 in standard/timelapse/aperture/macro video");
    TCHECK(rear_def_1080p60 && rear_def_4k60 && front_def_1080p60 && front_def_4k60,
           "T7 CameraProfiles.json preserves rear & front 16:9 1080p60 and 4K60 video profiles");

    /* Pure helper verification */
    uint32_t sw = 0u, sh = 0u;
    TCHECK(Os4AidlHalBackend::SanitizeVideoStreamDimsForXringIsp(2336u, 1080u, &sw, &sh) && sw == 1920u && sh == 1080u,
           "T7 SanitizeVideoStreamDimsForXringIsp(2336x1080) -> 1920x1080");
    TCHECK(!Os4AidlHalBackend::SanitizeVideoStreamDimsForXringIsp(1920u, 1080u, &sw, &sh) && sw == 1920u && sh == 1080u,
           "T7 SanitizeVideoStreamDimsForXringIsp preserves 1920x1080");
    TCHECK(!Os4AidlHalBackend::SanitizeVideoStreamDimsForXringIsp(3840u, 2160u, &sw, &sh) && sw == 3840u && sh == 2160u,
           "T7 SanitizeVideoStreamDimsForXringIsp preserves 3840x2160");
    TCHECK(Os4AidlHalBackend::SanitizeVideoCaptureDimsForXringIsp(4160u, 1928u, true, &sw, &sh) && sw == 4096u && sh == 2304u,
           "T7 SanitizeVideoCaptureDimsForXringIsp(4160x1928, sanitized=true) -> 4096x2304");
}

} // namespace

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
    const char *env_tmp = getenv("TMPDIR");
    const std::string scratch = (argc > 1 && argv[1] && argv[1][0])
                                    ? std::string(argv[1])
                                    : std::string(env_tmp && env_tmp[0] ? env_tmp : ".");
    const std::string prof_path = (argc > 2 && argv[2] && argv[2][0])
                                      ? std::string(argv[2])
                                      : std::string("src/xiaomi-dijun-bsp/bsp/camera-daemon/configs/CameraProfiles.json");
    (void)mkdir(scratch.c_str(), 0755);

    const int fd_before = count_open_fds();
    run_t1_t2_t3_profiles_and_validation(prof_path);
    run_t4_t5_storm_guard_and_video_multistream(scratch);
    run_t6_video_0x8004_pipeline_and_warm_snapshot(scratch);
    run_t7_b000040_q5_video_profiles_and_60fps_guard(prof_path);
    const int fd_after = count_open_fds();
    const int fd_delta = fd_after - fd_before;

    TCHECK(fd_delta == 0, "GLOBAL zero FD leak (fd_delta == 0)");
    printf("TEST_B000037_B_CAM_VIDEO_MODE: pass=%d fail=%d fd_delta=%d\n", g_pass, g_fail, fd_delta);
    return (g_fail == 0 && fd_delta == 0) ? 0 : 1;
}
