/* SPDX-License-Identifier: Apache-2.0
 * MOD05 Closure Host Unit Test:
 *   - T1: Binary-exact `.115` 0x2000003e (`availableProfileLevel`) 4-level `-1` sentinel parser
 *         (`GetModeInfo @ 0x15d914`, `GetSpecInfo @ 0x15da14`, `GetStreamInfo @ 0x15de40`,
 *          `GetDetailInfo @ 0x15e294` with `<6` int underflow guard) + 100% mirror parity vs 0x30000002
 *         + strict `< 58,000 B` soft budget & `count <= 48,000` across all 6 sensors.
 *   - T2: Adversarial / malformed metadata negative tests (prove parser rejects underflow / truncation).
 *   - T3: `.115` `CameraAbilityBuilder` spec-search contract across all 6 sensors x all 20 modes:
 *         `0x20000043` (`availableConfigurations`), `0x10050004` (`sceneZoomCap` / 100.0f),
 *         `0x2000001b` (`sceneMacroCap`), `0x0000000e` (`availableColorSpaces`),
 *         `0x10040005` (`sceneFlashSupportiveModes`), `0x50000001` (`sceneXmageSupportMode`),
 *         `0x20000033` (`supportedNightSubModes`), `0x0000000f` (`nightModeSupportedExposureTime`).
 *   - T4: Full Cartesian cross-check of `configs/CameraProfiles.json` (rear 18 modes + front 7 modes +
 *         default VIDEO/CINEMA) against `0x2000003e` (`ValidateOutputProfile` & `IsMatchVideoProfiles`),
 *         plus SLOW-MO explicit SDR `videoPreviewProfiles` & `DOCUMENT_SCAN` `filteredModeList` gating.
 *   - T5: SLOW-MO HFR full-stack guard & `os4_hal_bridge` opMode `0x800D -> 0x8004 -> 0` + frame_dur_ns.
 *   - T6: NIGHT / SLOW-MO / PHOTO mode-switching + idempotent empty-stop teardown & zero FD leak.
 */
#include <cassert>
#include <cmath>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <dlfcn.h>
#include <fstream>
#include <map>
#include <pthread.h>
#include <set>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#include "cam_client_session.h"
#include "cam_server_core.h"
#include "cam_wire_protocol.h"
#include "ohos_metadata_codec.h"
#include "os4_hal_bridge.h"

#define main dijun_camera_daemon_main_unused
#include "dijun_camera_daemon.cpp"
#undef main

namespace {

using namespace OHOS::Camera;
using namespace OHOS::HDI::Camera;

constexpr int32_t kExpectedModes[21] = {
    0, 1, 2, 3, 4, 6, 8, 9, 11, 12, 13,
    14, 15, 16, 17, 18, 19, 20, 21, 23, 24,
};

struct SimDetail {
    int32_t fmt;
    int32_t w;
    int32_t h;
    int32_t fixed_fps;
    int32_t min_fps;
    int32_t max_fps;
    std::vector<int32_t> ability_ids;
    bool operator==(const SimDetail &o) const {
        return fmt == o.fmt && w == o.w && h == o.h &&
               fixed_fps == o.fixed_fps && min_fps == o.min_fps &&
               max_fps == o.max_fps && ability_ids == o.ability_ids;
    }
};

struct SimStream {
    int32_t stream_type;
    std::vector<SimDetail> details;
    bool operator==(const SimStream &o) const {
        return stream_type == o.stream_type && details == o.details;
    }
};

struct SimSpec {
    int32_t spec_id;
    std::vector<SimStream> streams;
};

/* Binary-exact simulation of `.115` `CameraAbilityParseUtil::GetDetailInfo` (0x15e294)
 * with explicit underflow guard (the real lib aborts if count < 6!). */
bool sim_get_detail_info(const int32_t *data, size_t start, size_t end_incl,
                         std::vector<SimDetail> &out, std::string &err)
{
    if (start > end_incl) {
        err = "empty detail range";
        return false;
    }
    size_t det_start = start;
    for (size_t i = start; i <= end_incl; ++i) {
        if (data[i] == -1) {
            if (i < det_start + 6u) {
                err = "detail underflow (<6 payload ints before -1 -> would abort in .115!)";
                return false;
            }
            SimDetail d{};
            d.fmt = data[det_start + 0u];
            d.w = data[det_start + 1u];
            d.h = data[det_start + 2u];
            d.fixed_fps = data[det_start + 3u];
            d.min_fps = data[det_start + 4u];
            d.max_fps = data[det_start + 5u];
            for (size_t k = det_start + 6u; k < i; ++k) {
                d.ability_ids.push_back(data[k]);
            }
            out.push_back(d);
            det_start = i + 1u;
        }
    }
    if (det_start != end_incl + 1u) {
        err = "trailing unterminated detail";
        return false;
    }
    return !out.empty();
}

/* Binary-exact simulation of `.115` `GetStreamInfo` (0x15de40): 2x `-1` terminator */
bool sim_get_stream_info(const int32_t *data, size_t start, size_t end_incl,
                         std::vector<SimStream> &out, std::string &err)
{
    if (start + 1u > end_incl) {
        err = "empty stream range";
        return false;
    }
    size_t st_start = start;
    size_t i = start + 1u;
    while (i <= end_incl) {
        if (data[i] == -1 && data[i - 1u] == -1) {
            if (st_start + 1u >= i) {
                err = "empty stream block before 2x -1";
                return false;
            }
            SimStream st{};
            st.stream_type = data[st_start];
            if (st.stream_type != 0 && st.stream_type != 1 && st.stream_type != 2) {
                err = "invalid stream_type";
                return false;
            }
            if (!sim_get_detail_info(data, st_start + 1u, i - 1u, st.details, err)) {
                return false;
            }
            out.push_back(st);
            st_start = i + 1u;
            i = st_start + 1u;
        } else {
            ++i;
        }
    }
    if (st_start != end_incl + 1u) {
        err = "unterminated stream block (missing 2x -1)";
        return false;
    }
    return !out.empty();
}

/* Binary-exact simulation of `.115` `GetSpecInfo` (0x15da14): 3x `-1` terminator */
bool sim_get_spec_info(const int32_t *data, size_t start, size_t end_incl,
                       std::vector<SimSpec> &out, std::string &err)
{
    if (start + 2u > end_incl) {
        err = "empty spec range";
        return false;
    }
    size_t sp_start = start;
    size_t i = start + 2u;
    while (i <= end_incl) {
        if (data[i] == -1 && data[i - 1u] == -1 && data[i - 2u] == -1) {
            if (sp_start + 2u >= i) {
                err = "empty spec block before 3x -1";
                return false;
            }
            SimSpec sp{};
            sp.spec_id = data[sp_start];
            if (!sim_get_stream_info(data, sp_start + 1u, i - 1u, sp.streams, err)) {
                return false;
            }
            out.push_back(sp);
            sp_start = i + 1u;
            i = sp_start + 2u;
        } else {
            ++i;
        }
    }
    if (sp_start != end_incl + 1u) {
        err = "unterminated spec block (missing 3x -1)";
        return false;
    }
    return !out.empty();
}

/* Binary-exact simulation of `.115` `GetModeInfo` (0x15d914): 4x `-1` terminator */
bool sim_parse_all_profile_levels(const std::vector<int32_t> &arr,
                                  std::map<int32_t, std::vector<SimSpec>> &out,
                                  std::string &err)
{
    out.clear();
    if (arr.size() < 4u) {
        err = "array size < 4";
        return false;
    }
    size_t mode_start = 0u;
    size_t i = 0u;
    while (i + 3u < arr.size()) {
        if (arr[i] == -1 && arr[i + 1u] == -1 && arr[i + 2u] == -1 && arr[i + 3u] == -1) {
            if (i <= mode_start) {
                err = "empty mode block before 4x -1";
                return false;
            }
            int32_t mode_id = arr[mode_start];
            if (out.count(mode_id) != 0u) {
                err = "duplicate mode_id";
                return false;
            }
            std::vector<SimSpec> specs;
            /* Matches `15d9c4: add w1, w10, #1; add w2, w11, #2` */
            if (!sim_get_spec_info(arr.data(), mode_start + 1u, i + 2u, specs, err)) {
                return false;
            }
            out[mode_id] = std::move(specs);
            mode_start = i + 4u;
            i = mode_start;
        } else {
            ++i;
        }
    }
    if (mode_start != arr.size()) {
        err = "unterminated trailing bytes (missing 4x -1)";
        return false;
    }
    return !out.empty();
}

/* Exact simulation of `GetAbilityInfo` (0x15f800..0x15fc98) & `GetAvailableConfiguration` (0x15ec0c):
 * `[modeId, specId, val0, ..., -1, -1]` (rejects empty spec which aborts at 0x15fc44). */
bool sim_get_ability_info(const std::vector<int32_t> &arr, int32_t target_mode, int32_t target_spec,
                          std::vector<int32_t> &out_vals, std::string &err)
{
    out_vals.clear();
    if (arr.size() < 2u) {
        err = "too short (<2)";
        return false;
    }
    size_t mode_start = 0u;
    size_t i = 1u;
    bool found = false;
    while (i < arr.size()) {
        if (arr[i] == -1 && arr[i - 1u] == -1) {
            if (i <= mode_start + 1u) {
                err = "empty mode block in ability info";
                return false;
            }
            int32_t mode_id = arr[mode_start];
            /* Scan specs inside [mode_start + 1, i - 1] delimited by single -1 */
            size_t sp_start = mode_start + 1u;
            for (size_t j = mode_start + 1u; j <= i - 1u; ++j) {
                if (arr[j] == -1) {
                    if (j <= sp_start + 1u) {
                        err = "empty spec payload (would underflow/abort at 0x15fc44!)";
                        return false;
                    }
                    int32_t spec_id = arr[sp_start];
                    if (mode_id == target_mode && spec_id == target_spec) {
                        out_vals.assign(arr.begin() + static_cast<ptrdiff_t>(sp_start + 1u),
                                        arr.begin() + static_cast<ptrdiff_t>(j));
                        found = true;
                    }
                    sp_start = j + 1u;
                }
            }
            if (sp_start != i) {
                err = "unterminated spec in ability info";
                return false;
            }
            mode_start = i + 1u;
            i = mode_start + 1u;
        } else {
            ++i;
        }
    }
    if (mode_start != arr.size()) {
        err = "missing trailing double -1 terminator";
        return false;
    }
    if (!found) {
        err = "mode/spec not found";
    }
    return found;
}

std::vector<int32_t> entry_to_i32(const MetaEntry *e)
{
    assert(e != nullptr && e->data_type == OHOS_META_TYPE_INT32);
    assert(e->raw.size() == e->count * 4u);
    std::vector<int32_t> v(e->count);
    if (e->count > 0u) {
        memcpy(v.data(), e->raw.data(), e->count * 4u);
    }
    return v;
}

struct dijun_cam_sensor_desc make_desc(uint32_t sid)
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

int count_open_fds()
{
    DIR *dir = opendir("/proc/self/fd");
    if (!dir) return -1;
    int n = 0;
    while (struct dirent *de = readdir(dir)) {
        if (de->d_name[0] != '.') ++n;
    }
    closedir(dir);
    return n;
}

/* Minimal strict JSON parser for validating configs/CameraProfiles.json without external deps */
struct JVal {
    enum Type { J_NULL, J_BOOL, J_NUM, J_STR, J_ARR, J_OBJ } type = J_NULL;
    bool b = false;
    double num = 0.0;
    std::string s;
    std::vector<JVal> arr;
    std::map<std::string, JVal> obj;
    const JVal *get(const std::string &k) const {
        if (type != J_OBJ) return nullptr;
        auto it = obj.find(k);
        return (it == obj.end()) ? nullptr : &it->second;
    }
};

struct JParser {
    const std::string &src;
    size_t p = 0u;
    void skip_ws() {
        while (p < src.size() && (src[p] == ' ' || src[p] == '\t' || src[p] == '\n' || src[p] == '\r')) ++p;
    }
    std::string parse_str() {
        assert(p < src.size() && src[p] == '"');
        ++p;
        std::string out;
        while (p < src.size() && src[p] != '"') {
            if (src[p] == '\\') {
                ++p;
                assert(p < src.size());
                out.push_back(src[p++]);
            } else {
                out.push_back(src[p++]);
            }
        }
        assert(p < src.size() && src[p] == '"');
        ++p;
        return out;
    }
    JVal parse_val() {
        skip_ws();
        assert(p < src.size());
        JVal v{};
        char c = src[p];
        if (c == '"') {
            v.type = JVal::J_STR;
            v.s = parse_str();
        } else if (c == '{') {
            v.type = JVal::J_OBJ;
            ++p;
            skip_ws();
            if (p < src.size() && src[p] == '}') { ++p; return v; }
            while (true) {
                skip_ws();
                std::string k = parse_str();
                skip_ws();
                assert(p < src.size() && src[p] == ':');
                ++p;
                v.obj[k] = parse_val();
                skip_ws();
                assert(p < src.size());
                if (src[p] == '}') { ++p; break; }
                assert(src[p] == ',');
                ++p;
            }
        } else if (c == '[') {
            v.type = JVal::J_ARR;
            ++p;
            skip_ws();
            if (p < src.size() && src[p] == ']') { ++p; return v; }
            while (true) {
                v.arr.push_back(parse_val());
                skip_ws();
                assert(p < src.size());
                if (src[p] == ']') { ++p; break; }
                assert(src[p] == ',');
                ++p;
            }
        } else if (c == 't') {
            assert(src.compare(p, 4u, "true") == 0);
            p += 4u; v.type = JVal::J_BOOL; v.b = true;
        } else if (c == 'f') {
            assert(src.compare(p, 5u, "false") == 0);
            p += 5u; v.type = JVal::J_BOOL; v.b = false;
        } else if (c == 'n') {
            assert(src.compare(p, 4u, "null") == 0);
            p += 4u; v.type = JVal::J_NULL;
        } else {
            char *ep = nullptr;
            v.num = strtod(src.c_str() + p, &ep);
            assert(ep != src.c_str() + p);
            p = static_cast<size_t>(ep - src.c_str());
            v.type = JVal::J_NUM;
        }
        return v;
    }
};

int32_t fmt_str_to_meta(const std::string &f)
{
    if (f == "YUV_420_SP") return OHOS_META_CAMERA_FORMAT_YCRCB_420_SP; /* 3 -> FW 1003 */
    if (f == "YCBCR_P010") return OHOS_META_CAMERA_FORMAT_YCBCR_P010;   /* 6 -> FW 2001 */
    if (f == "YCRCB_P010") return OHOS_META_CAMERA_FORMAT_YCRCB_P010;   /* 7 -> FW 2002 */
    if (f == "JPEG")       return OHOS_META_CAMERA_FORMAT_JPEG;         /* 5 -> FW 2000 */
    if (f == "DNG")        return OHOS_META_CAMERA_FORMAT_DNG;          /* 8 -> FW 4 */
    return -1;
}

int32_t mode_name_to_dot115_scene_mode(const std::string &mn)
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

struct ServerCtx {
    DijunCamServerCore *srv;
    const char *sock;
    volatile sig_atomic_t *stop;
};

void *run_server_thread(void *arg)
{
    auto *ctx = static_cast<ServerCtx *>(arg);
    (void)ctx->srv->RunLoop(ctx->sock, true, ctx->stop);
    return nullptr;
}

std::vector<uint8_t> make_fps_blob(int32_t fmin, int32_t fmax)
{
    MetaEntry e{};
    e.tag_id = OHOS_CONTROL_AE_TARGET_FPS_RANGE;
    e.data_type = OHOS_META_TYPE_INT32;
    e.count = 2u;
    e.raw.resize(8u);
    memcpy(e.raw.data(), &fmin, 4u);
    memcpy(e.raw.data() + 4u, &fmax, 4u);
    std::vector<uint8_t> out;
    assert(OhosMetadataCodec::EncodeEntries({e}, out));
    return out;
}

std::vector<uint8_t> make_night_ctrl_blob(uint8_t sub_mode, int32_t exp_ms)
{
    MetaEntry e1{};
    e1.tag_id = OHOS_CONTROL_NIGHT_SUB_MODE;
    e1.data_type = OHOS_META_TYPE_BYTE;
    e1.count = 1u;
    e1.raw = {sub_mode};
    MetaEntry e2{};
    e2.tag_id = OHOS_CONTROL_EXPOSURE_TIME;
    e2.data_type = OHOS_META_TYPE_UINT32;
    e2.count = 1u;
    e2.raw.resize(4u);
    uint32_t exp_u32 = static_cast<uint32_t>(exp_ms);
    memcpy(e2.raw.data(), &exp_u32, 4u);
    std::vector<uint8_t> out;
    assert(OhosMetadataCodec::EncodeEntries({e1, e2}, out));
    return out;
}

void test_t1_profile_level_and_mirror_parity()
{
    size_t max_bytes = 0u;
    for (uint32_t sid = 0u; sid < 6u; ++sid) {
        auto desc = make_desc(sid);
        std::vector<uint8_t> blob;
        OhosMetadataCodec::BuildCameraAbility(desc, blob);
        assert(!blob.empty());
        assert(blob.size() < OhosMetadataCodec::kCameraAbilitySoftBudgetBytes);
        assert(blob.size() <= OhosMetadataCodec::kCameraAbilityMaxBytes);
        if (blob.size() > max_bytes) max_bytes = blob.size();

        std::vector<MetaEntry> ents;
        assert(OhosMetadataCodec::DecodeEntries(blob, ents));
        for (const auto &e : ents) {
            assert(e.count <= OhosMetadataCodec::kMaxMetadataPerTagCount);
        }

        const auto plv = entry_to_i32(OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_AVAILABLE_PROFILE_LEVEL));
        const auto extv = entry_to_i32(OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_STREAM_AVAILABLE_EXTEND_CONFIGURATIONS));

        std::map<int32_t, std::vector<SimSpec>> parsed_pl;
        std::string err;
        bool ok = sim_parse_all_profile_levels(plv, parsed_pl, err);
        if (!ok) {
            fprintf(stderr, "T1 FAIL sid=%u: %s\n", sid, err.c_str());
        }
        assert(ok);
        assert(parsed_pl.size() == 21u);

        for (int32_t m : kExpectedModes) {
            assert(parsed_pl.count(m) == 1u);
            assert(parsed_pl[m].size() == 1u);
            assert(parsed_pl[m][0].spec_id == 0);
            assert(parsed_pl[m][0].streams.size() >= 2u);

            /* Red-team check: exact stride-4 Boyer-Moore jump scanner from `.115` `GetModeInfo` (0x15d93c)
             * and `HCameraHostManager` (svc @ 0x1b4840) must find the exact same mode range! */
            uint32_t w10 = 0u;
            uint32_t w11 = 0u;
            const uint32_t cnt = static_cast<uint32_t>(plv.size());
            bool bm_hit = false;
            while (w11 + 3u < cnt) {
                if (plv[w11 + 3u] != -1) {
                    w11 += 4u;
                    continue;
                }
                if (plv[w11 + 2u] == -1 && plv[w11 + 1u] == -1 && plv[w11] == -1) {
                    if (plv[w10] == m) {
                        std::vector<SimSpec> bm_specs;
                        std::string bm_err;
                        assert(sim_get_spec_info(plv.data(), w10 + 1u, w11 + 2u, bm_specs, bm_err));
                        assert(bm_specs.size() == 1u && bm_specs[0].streams == parsed_pl[m][0].streams);
                        bm_hit = true;
                        break;
                    }
                    w10 = w11 + 4u;
                    w11 = w10;
                } else {
                    w11 += 1u;
                }
            }
            assert(bm_hit);
        }
        /* Ensure zero accidental 5x consecutive -1 runs anywhere in 0x2000003e */
        for (size_t k = 0u; k + 4u < plv.size(); ++k) {
            assert(!(plv[k] == -1 && plv[k + 1u] == -1 && plv[k + 2u] == -1 &&
                     plv[k + 3u] == -1 && plv[k + 4u] == -1));
        }
        for (int32_t bad_m : {5, 7, 10, 22}) {
            assert(parsed_pl.count(bad_m) == 0u);
        }

        /* Verify 100% mirror parity vs 0x30000002 (streamExtendConfigurations) */
        size_t pos = 0u;
        size_t ext_modes = 0u;
        while (pos < extv.size()) {
            int32_t m = extv[pos++];
            assert(parsed_pl.count(m) == 1u);
            std::vector<SimStream> ext_streams;
            while (pos < extv.size() && extv[pos] != -1) {
                SimStream st{};
                st.stream_type = extv[pos++];
                while (pos + 6u < extv.size() && extv[pos] != -1) {
                    SimDetail d{};
                    d.fmt = extv[pos + 0u];
                    d.w = extv[pos + 1u];
                    d.h = extv[pos + 2u];
                    d.fixed_fps = extv[pos + 3u];
                    d.min_fps = extv[pos + 4u];
                    d.max_fps = extv[pos + 5u];
                    assert(extv[pos + 6u] == -1);
                    st.details.push_back(d);
                    pos += 7u;
                }
                assert(pos < extv.size() && extv[pos] == -1);
                ++pos;
                ext_streams.push_back(st);
            }
            assert(pos < extv.size() && extv[pos] == -1);
            ++pos;
            assert(ext_streams == parsed_pl[m][0].streams);
            ++ext_modes;
        }
        assert(ext_modes == 21u);
        printf("  [T1] device/%u: blob=%zu B (<58000) pl_ints=%zu ext_ints=%zu modes=21 mirror=EXACT\n",
               sid, blob.size(), plv.size(), extv.size());
    }
    printf("[MOD05-C-T1] PASS: 6/6 sensors 0x2000003e 4-level sentinels & 0x30000002 mirror exact (max=%zu B)\n",
           max_bytes);
}

void test_t2_malformed_negative_cases()
{
    std::map<int32_t, std::vector<SimSpec>> out;
    std::string err;

    assert(!sim_parse_all_profile_levels({}, out, err));
    assert(!sim_parse_all_profile_levels({4, 0, -1}, out, err));
    /* Missing 4th -1 */
    assert(!sim_parse_all_profile_levels({4, 0, 0, 3, 1920, 1080, 0, 15, 30, -1, -1, -1}, out, err));
    /* Underflow detail (<6 payload ints before -1 -> would abort in .115 GetDetailInfo!) */
    assert(!sim_parse_all_profile_levels({4, 0, 0, 3, 1920, 1080, 0, 15, -1, -1, -1, -1}, out, err));
    /* Empty stream block */
    assert(!sim_parse_all_profile_levels({4, 0, 0, -1, -1, -1, -1}, out, err));
    /* Duplicate mode block */
    assert(!sim_parse_all_profile_levels({4, 0, 0, 3, 640, 480, 0, 15, 30, -1, -1, -1, -1,
                                          4, 0, 0, 3, 640, 480, 0, 15, 30, -1, -1, -1, -1}, out, err));
    /* Minimal valid 1-detail mode block must pass */
    assert(sim_parse_all_profile_levels({4, 0, 0, 3, 1440, 1080, 0, 15, 30, -1, -1, -1, -1}, out, err));
    assert(out[4][0].streams[0].details[0].w == 1440);

    /* GetAbilityInfo malformed cases (empty spec aborts at 0x15fc44!) */
    std::vector<int32_t> vals;
    assert(!sim_get_ability_info({4, 0, -1, -1}, 4, 0, vals, err));
    assert(!sim_get_ability_info({4, 0, 1, -1}, 4, 0, vals, err));
    assert(!sim_get_ability_info({4, -1, -1}, 4, 0, vals, err));
    assert(sim_get_ability_info({4, 0, 50, 12000, -1, -1}, 4, 0, vals, err));
    assert(vals.size() == 2u && vals[0] == 50 && vals[1] == 12000);

    printf("[MOD05-C-T2] PASS: All 9 malformed/underflow/truncation negative cases rejected\n");
}

void test_t3_spec_search_ability_builder_contract()
{
    for (uint32_t sid = 0u; sid < 6u; ++sid) {
        auto desc = make_desc(sid);
        const bool is_front = (sid == 1u || sid == 5u);
        std::vector<uint8_t> blob;
        OhosMetadataCodec::BuildCameraAbility(desc, blob);
        std::vector<MetaEntry> ents;
        assert(OhosMetadataCodec::DecodeEntries(blob, ents));

        const auto ac = entry_to_i32(OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_AVAILABLE_CONFIGURATIONS));
        const auto szc = entry_to_i32(OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_SCENE_ZOOM_CAP));
        const auto smc = entry_to_i32(OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_SCENE_MACRO_CAP));
        const auto acs = entry_to_i32(OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_AVAILABLE_COLOR_SPACES));
        const auto sfm = entry_to_i32(OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_SCENE_FLASH_SUPPORTIVE_MODES));
        const auto scs = entry_to_i32(OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_SCENE_COLOR_STYLES));
        const auto nsm = entry_to_i32(OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_NIGHT_SUB_MODES));
        const auto net = entry_to_i32(OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_NIGHT_MODE_SUPPORTED_EXPOSURE_TIME));

        const MetaEntry *zrf = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_ZOOM_RATIO_RANGE);
        assert(zrf && zrf->count == 2u);
        float zrng[2]{};
        memcpy(zrng, zrf->raw.data(), 8u);

        for (int32_t m : kExpectedModes) {
            std::vector<int32_t> cfg_tags;
            std::string err;
            assert(sim_get_ability_info(ac, m, 0, cfg_tags, err));
            std::set<int32_t> tset(cfg_tags.begin(), cfg_tags.end());
            assert(tset.count(static_cast<int32_t>(OHOS_ABILITY_SCENE_ZOOM_CAP)) == 1u);
            assert(tset.count(static_cast<int32_t>(OHOS_ABILITY_SCENE_MACRO_CAP)) == 1u);
            assert(tset.count(static_cast<int32_t>(OHOS_ABILITY_AVAILABLE_COLOR_SPACES)) == 1u);
            assert(tset.count(static_cast<int32_t>(OHOS_ABILITY_SCENE_FLASH_SUPPORTIVE_MODES)) == 1u);
            assert(tset.count(static_cast<int32_t>(OHOS_ABILITY_SCENE_COLOR_STYLES)) == 1u);

            /* FillZoomRatioRange: requires exactly 2 ints, divided by 100.0f */
            std::vector<int32_t> zv;
            assert(sim_get_ability_info(szc, m, 0, zv, err));
            assert(zv.size() == 2u);
            assert(fabsf(static_cast<float>(zv[0]) / 100.0f - zrng[0]) < 1e-3f);
            assert(fabsf(static_cast<float>(zv[1]) / 100.0f - zrng[1]) < 1e-3f);

            /* FillMacro / IsSupportMacro: requires size == 1 */
            std::vector<int32_t> mv;
            assert(sim_get_ability_info(smc, m, 0, mv, err));
            assert(mv.size() == 1u);
            const int32_t expect_macro = (sid == 0u || sid == 2u) ? 1 : 0;
            assert(mv[0] == expect_macro);

            /* FillColorSpaces: SRGB must be in values (NOT eaten as specId!) */
            std::vector<int32_t> cv;
            assert(sim_get_ability_info(acs, m, 0, cv, err));
            assert(cv.size() == (is_front ? 6u : 7u));
            assert(cv[0] == OHOS_META_COLOR_SPACE_SRGB);
            std::set<int32_t> cset(cv.begin(), cv.end());
            assert(cset.count(OHOS_META_COLOR_SPACE_BT709_LIMIT) == 1u);
            assert(cset.count(OHOS_META_COLOR_SPACE_BT2020_HLG_LIMIT) == (is_front ? 0u : 1u));

            /* FillFlashModes */
            std::vector<int32_t> fv;
            assert(sim_get_ability_info(sfm, m, 0, fv, err));
            if (desc.flash_available) {
                assert((fv == std::vector<int32_t>{0, 1, 2, 3}));
            } else {
                assert((fv == std::vector<int32_t>{0}));
            }

            /* FillColorEffects (0x50000001 sceneXmageSupportMode): Hald8Color 4 styles preserved */
            std::vector<int32_t> xv;
            assert(sim_get_ability_info(scs, m, 0, xv, err));
            assert((xv == std::vector<int32_t>{0, 1, 2, 3}));

            if (m == 4 /* NIGHT */) {
                assert(tset.count(static_cast<int32_t>(OHOS_ABILITY_NIGHT_SUB_MODES)) == 1u);
                assert(tset.count(static_cast<int32_t>(OHOS_ABILITY_NIGHT_MODE_SUPPORTED_EXPOSURE_TIME)) == 1u);
                std::vector<int32_t> nv, ev;
                assert(sim_get_ability_info(nsm, 4, 0, nv, err));
                assert(nv == (is_front ? std::vector<int32_t>{0} : std::vector<int32_t>{0, 1, 2}));
                assert(sim_get_ability_info(net, 4, 0, ev, err));
                assert((ev == std::vector<int32_t>{0, 1000, 2000, 4000, 8000, 15000, 30000}));
            }
        }
        const MetaEntry *orig_e = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_ORIGINAL_IMAGE_SUPPORTED);
        assert(orig_e && orig_e->data_type == OHOS_META_TYPE_BYTE);
        if (is_front) {
            assert((orig_e->raw == std::vector<uint8_t>{0u, 1u, 3u, 4u}));
        } else {
            /* `.115` identity mapping: HIGH_RES_PHOTO is 14 (11 is PRO_PHOTO) */
            assert((orig_e->raw == std::vector<uint8_t>{0u, 1u, 3u, 4u, 11u, 14u}));
        }
    }
    printf("[MOD05-C-T3] PASS: 6 sensors x 20 modes = 120 spec-search CameraAbilityBuilder contexts + orig_img_modes(14) exact\n");
}

void test_t4_camera_profiles_json_cartesian_cross_check()
{
    const char *prof_path = "src/xiaomi-dijun-bsp/bsp/camera-daemon/configs/CameraProfiles.json";
    std::ifstream ifs(prof_path);
    assert(ifs.good());
    std::ostringstream oss;
    oss << ifs.rdbuf();
    const std::string raw = oss.str();
    assert(raw.find("960") == std::string::npos);

    JParser jp{raw, 0u};
    JVal root = jp.parse_val();
    assert(root.type == JVal::J_OBJ);

    /* Verify supportedMode gating for DOCUMENT_SCAN / STAGE / TELE_CONVERTER */
    const JVal *sup = root.get("supportedMode");
    assert(sup != nullptr);
    auto has_str = [](const JVal *arr, const std::string &needle) -> bool {
        if (!arr || arr->type != JVal::J_ARR) return false;
        for (const auto &it : arr->arr) {
            if (it.type == JVal::J_STR && it.s == needle) return true;
        }
        return false;
    };
    const JVal *bar = sup->get("modeBarList");
    const JVal *more = sup->get("moreModeList");
    const JVal *filt = sup->get("filteredModeList");
    assert(has_str(bar, "NIGHT") && has_str(bar, "PHOTO") && has_str(bar, "VIDEO"));
    assert(has_str(more, "SLOW-MO"));
    assert(!has_str(bar, "DOCUMENT_SCAN") && !has_str(more, "DOCUMENT_SCAN"));
    assert(has_str(filt, "DOCUMENT_SCAN"));
    assert(!has_str(bar, "STAGE") && !has_str(more, "STAGE"));
    assert(!has_str(bar, "TELE_CONVERTER") && !has_str(more, "TELE_CONVERTER"));

    /* Build parsed 0x2000003e for logical rear (device/0) and logical front (device/1) */
    std::map<int32_t, std::vector<SimSpec>> pl_rear, pl_front;
    for (uint32_t sid : {0u, 1u}) {
        std::vector<uint8_t> blob;
        OhosMetadataCodec::BuildCameraAbility(make_desc(sid), blob);
        std::vector<MetaEntry> ents;
        assert(OhosMetadataCodec::DecodeEntries(blob, ents));
        const auto plv = entry_to_i32(OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_AVAILABLE_PROFILE_LEVEL));
        std::string err;
        assert(sim_parse_all_profile_levels(plv, (sid == 0u) ? pl_rear : pl_front, err));
    }

    auto has_profile = [](const std::vector<SimStream> &streams, int32_t stype,
                          int32_t fmt, int32_t w, int32_t h, int32_t fps_req) -> bool {
        for (const auto &st : streams) {
            if (st.stream_type != stype) continue;
            for (const auto &d : st.details) {
                if (d.fmt == fmt && d.w == w && d.h == h) {
                    if (stype != 1 || fps_req <= 0) return true;
                    /* Matches `.115` `IsMatchVideoProfiles` @ 0x1cd1e8: cap.min <= req && cap.max >= req */
                    if (d.min_fps <= fps_req && d.max_fps >= fps_req) return true;
                }
            }
        }
        return false;
    };

    size_t checked_tuples = 0u;
    const JVal *caps = root.get("cameraCapability");
    assert(caps && caps->type == JVal::J_ARR && caps->arr.size() >= 2u);
    for (const auto &cc : caps->arr) {
        int cam_type = static_cast<int>(cc.get("cameraType")->num);
        const bool is_front = (cam_type == 2);
        const auto &pl_map = is_front ? pl_front : pl_rear;
        const JVal &td = cc.get("cameraTypeData")->arr[0];
        const JVal *def = td.get("defaultData");
        assert(def != nullptr);

        std::vector<std::pair<std::string, const JVal *>> checks;
        checks.push_back({"VIDEO", def});
        if (!is_front) {
            checks.push_back({"CINEMA", def});
            checks.push_back({"PRO-VIDEO", def});
        }
        const JVal *fsd = td.get("foldStateData");
        assert(fsd && fsd->type == JVal::J_ARR);
        for (const auto &fs : fsd->arr) {
            checks.push_back({fs.get("modeName")->s, fs.get("modeData")});
        }

        for (const auto &kv : checks) {
            const std::string &mn = kv.first;
            const JVal *md = kv.second;
            int32_t sm = mode_name_to_dot115_scene_mode(mn);
            assert(sm >= 0);
            assert(pl_map.count(sm) == 1u);
            const auto &streams = pl_map.at(sm)[0].streams;

            /* Explicit check: SLOW-MO MUST define its own SDR-only videoPreviewProfiles (no P010 inheritance!) */
            if (mn == "SLOW-MO") {
                const JVal *vpp = md->get("videoPreviewProfiles");
                assert(vpp && vpp->type == JVal::J_ARR && vpp->arr.size() >= 4u);
                for (const auto &item : vpp->arr) {
                    const JVal *fmts = item.get("format");
                    assert(fmts && fmts->arr.size() == 1u && fmts->arr[0].s == "YUV_420_SP");
                }
            }

            /* Resolve effective blocks (inheriting from defaultData when absent, matching Camera.hap) */
            auto check_list = [&](const char *key, int32_t stype, bool allow_inherit) {
                const JVal *arr = md->get(key);
                if ((!arr || arr->arr.empty()) && allow_inherit) {
                    arr = def->get(key);
                }
                if (!arr || arr->type != JVal::J_ARR) return;
                for (const auto &item : arr->arr) {
                    int32_t w = static_cast<int32_t>(item.get("profileWidth")->num);
                    int32_t h = static_cast<int32_t>(item.get("profileHeight")->num);
                    const JVal *fmts = item.get("format");
                    assert(fmts && fmts->type == JVal::J_ARR && !fmts->arr.empty());
                    const JVal *fpsa = item.get("frameRateArray");
                    for (const auto &fj : fmts->arr) {
                        int32_t mfmt = fmt_str_to_meta(fj.s);
                        assert(mfmt > 0);
                        /* CINEMA/PRO-VIDEO/VIDEO default 8K is valid on VIDEO(2)/PRO-VIDEO(12), not CINEMA(24) */
                        if (mn == "CINEMA" && w >= 7680) continue;
                        if (stype == 1 && fpsa && fpsa->type == JVal::J_ARR && !fpsa->arr.empty()) {
                            for (const auto &fr : fpsa->arr) {
                                int32_t fps = static_cast<int32_t>(fr.num);
                                if (mn == "CINEMA" && fps > 30) continue;
                                if (!has_profile(streams, stype, mfmt, w, h, fps)) {
                                    fprintf(stderr, "T4 MISS cam=%d mode=%s(sm=%d) key=%s fmt=%s(%d) %dx%d@%d\n",
                                            cam_type, mn.c_str(), sm, key, fj.s.c_str(), mfmt, w, h, fps);
                                    assert(false);
                                }
                                ++checked_tuples;
                            }
                        } else {
                            if (!has_profile(streams, stype, mfmt, w, h, 0)) {
                                fprintf(stderr, "T4 MISS cam=%d mode=%s(sm=%d) key=%s fmt=%s(%d) %dx%d\n",
                                        cam_type, mn.c_str(), sm, key, fj.s.c_str(), mfmt, w, h);
                                assert(false);
                            }
                            ++checked_tuples;
                        }
                    }
                }
            };

            const bool is_vid_mode = (mn == "VIDEO" || mn == "CINEMA" || mn == "PRO-VIDEO" ||
                                      mn == "SLOW-MO" || mn == "TIME-LAPSE" || mn == "APERTURE_VIDEO" ||
                                      mn == "SUPER_MACRO_VIDEO");
            if (is_vid_mode) {
                check_list("videoPreviewProfiles", 0, true);
                check_list("videoProfiles", 1, true);
                if (md->get("photoProfiles")) {
                    check_list("photoProfiles", 2, false);
                }
            } else {
                check_list("photoPreviewProfiles", 0, true);
                check_list("photoProfiles", 2, true);
            }
        }
    }
    assert(checked_tuples >= 250u);
    /* Verify secondary physical/logical sensors (device/2, device/3, device/4, device/5) also parse cleanly
     * and preserve full alias parity (device/4 == device/0, device/5 == device/1) + S5KJN1 8160x6144 HIGH-RES. */
    for (uint32_t sid : {2u, 3u, 4u, 5u}) {
        std::vector<uint8_t> blob;
        OhosMetadataCodec::BuildCameraAbility(make_desc(sid), blob);
        std::vector<MetaEntry> ents;
        assert(OhosMetadataCodec::DecodeEntries(blob, ents));
        const auto plv = entry_to_i32(OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_AVAILABLE_PROFILE_LEVEL));
        std::map<int32_t, std::vector<SimSpec>> pm;
        std::string err;
        assert(sim_parse_all_profile_levels(plv, pm, err));
        assert(pm.size() == 21u);
        assert(has_profile(pm.at(4)[0].streams, 0, OHOS_META_CAMERA_FORMAT_YCRCB_420_SP, 1440, 1080, 0)); /* NIGHT preview */
        assert(has_profile(pm.at(6)[0].streams, 1, OHOS_META_CAMERA_FORMAT_YCRCB_420_SP, 1920, 1080, (sid == 5u) ? 120 : 240));
        assert(has_profile(pm.at(6)[0].streams, 1, OHOS_META_CAMERA_FORMAT_YCRCB_420_SP, 1280, 720, (sid == 5u) ? 120 : 240));
        if (sid == 2u) {
            assert(has_profile(pm.at(14)[0].streams, 2, OHOS_META_CAMERA_FORMAT_JPEG, 8160, 6144, 0));
        }
        if (sid == 4u) {
            assert(pm.at(6)[0].streams.size() == pl_rear.at(6)[0].streams.size());
        } else if (sid == 5u) {
            assert(pm.at(6)[0].streams.size() == pl_front.at(6)[0].streams.size());
        }
    }
    printf("[MOD05-C-T4] PASS: CameraProfiles.json %zu profile tuples + device/2..5 100%% hit 0x2000003e + DOCUMENT_SCAN filtered\n",
           checked_tuples);
}

void test_t5_and_t6_slowmo_hfr_and_mode_switch(const std::string &mock_so, const std::string &work_dir)
{
    const std::string cam_sock = work_dir + "/mod05c.sock";
    const std::string cap_dir = work_dir + "/caps";
    mkdir(cap_dir.c_str(), 0755);

    struct MockStatsView {
        uint32_t get_cam_ids_calls;
        uint32_t get_dev_iface_calls;
        uint32_t dev_open_calls;
        uint32_t config_streams_calls;
        uint32_t capture_req_calls;
        uint32_t flush_calls;
        uint32_t close_calls;
        uint32_t mali_alloc_calls;
        uint32_t req_buf_cb_calls;
        int32_t  last_cam_id;
        uint32_t last_width;
        uint32_t last_height;
        uint32_t total_reqs_submitted;
        uint32_t max_batch_n_reqs;
        uint32_t current_inflight_reqs;
        uint32_t max_inflight_reqs;
    };
    struct MockMetaStatsView {
        uint32_t session_params_nonnull_calls;
        uint32_t session_params_null_calls;
        uint32_t last_session_tag_cnt;
        uint32_t last_meta_awb_mode;
        uint32_t last_meta_cc_mode;
        uint32_t last_meta_af_mode;
        uint32_t last_meta_shading_mode;
        uint32_t last_meta_capture_intent;
        uint32_t af_trigger_start_seen;
        uint32_t req_settings_update_calls;
        int32_t  last_fps_min;
        int32_t  last_fps_max;
        uint32_t ae_precapture_start_seen;
        int32_t  last_ae_exp_comp;
        uint32_t last_flash_mode;
    };
    void *mh = dlopen(mock_so.c_str(), RTLD_NOW | RTLD_LOCAL);
    assert(mh != nullptr);
    using SetMaskFn = void (*)(uint32_t);
    using GetStatsFn = void (*)(MockStatsView *);
    using GetMetaStatsFn = void (*)(MockMetaStatsView *);
    auto fn_set_reject_mask = reinterpret_cast<SetMaskFn>(dlsym(mh, "dijun_mock_rcam_set_reject_op_mask"));
    auto fn_set_stall_mask = reinterpret_cast<SetMaskFn>(dlsym(mh, "dijun_mock_rcam_set_stall_op_mask"));
    auto fn_get_stats = reinterpret_cast<GetStatsFn>(dlsym(mh, "dijun_mock_rcam_get_stats"));
    auto fn_get_meta_stats = reinterpret_cast<GetMetaStatsFn>(dlsym(mh, "dijun_mock_rcam_get_meta_stats"));
    assert(fn_set_reject_mask != nullptr && fn_set_stall_mask != nullptr);
    assert(fn_get_stats != nullptr && fn_get_meta_stats != nullptr);
    fn_set_reject_mask(0u);
    fn_set_stall_mask(0u);

    /* Configure short first-frame timeout BEFORE spawning server thread (TSan clean) */
    setenv("DIJUN_CAM_FIRST_FRAME_TIMEOUT_MS", "25", 1);

    auto qframe_sync = [](DijunCamClientSession &c, uint32_t fn, uint32_t w, uint32_t h,
                          uint32_t sz, int dmabuf_fd, struct dijun_cam_frame_meta *meta, uint32_t stride) -> int {
        int acq = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
        assert(acq >= 0);
        int out_fd = -1, rel_fd = -1;
        int rc = c.QueueFrameZeroCopy(fn, w, h, sz, dmabuf_fd, acq, &out_fd, &rel_fd, meta, stride);
        close(acq);
        if (rel_fd >= 0) close(rel_fd);
        if (out_fd >= 0) close(out_fd);
        return rc;
    };

    DijunCamServerCore srv;
    struct dijun_os4_probe_cfg pcfg{};
    pcfg.provider_so_path = mock_so.c_str();
    pcfg.enable_hw_probe = 1u;
    pcfg.require_xrisp_dev = 0u;
    pcfg.skip_fork_preflight = 1u;
    srv.Init(&pcfg, cap_dir.c_str());

    volatile sig_atomic_t stop_srv = 0;
    ServerCtx sctx{&srv, cam_sock.c_str(), &stop_srv};
    pthread_t tid = 0;
    assert(pthread_create(&tid, nullptr, run_server_thread, &sctx) == 0);
    usleep(15000);

    const int fd_before = count_open_fds();
    {
        DijunCamClientSession cli;
        assert(cli.Connect(cam_sock.c_str()) == 0);
        DijunCameraHostImpl host(&cli);

        /* T5a: Rear device/0 IsStreamsSupported HFR matrix */
        OHOS::sptr<OHOS::HDI::HdiBase> dev0_base, op0_base;
        assert(host.OpenCamera_V1_7("device/0", nullptr, dev0_base) == 0);
        auto *dev0 = static_cast<DijunCameraDeviceImpl *>(dev0_base.GetRefPtr());
        assert(dev0->GetStreamOperator_V1_5(nullptr, op0_base) == 0);
        auto *op0 = static_cast<DijunStreamOperatorImpl *>(op0_base.GetRefPtr());

        auto make_vid = [](int32_t id, int32_t w, int32_t h) {
            StreamInfoLite s{};
            s.streamId_ = id;
            s.width_ = w;
            s.height_ = h;
            s.format_ = 24; /* NV21/YUV_420_SP */
            s.intent_ = DIJUN_STREAM_INTENT_VIDEO;
            return s;
        };
        int32_t stype = -1;
        const int32_t sm = static_cast<int32_t>(OHOS_OP_MODE_SLOW_MOTION);
        const int32_t vm = static_cast<int32_t>(OHOS_OP_MODE_VIDEO);

        /* Allowed rear SLOW-MO profiles (all real hardware combinations) */
        for (auto [w, h, fps] : std::vector<std::tuple<int32_t, int32_t, int32_t>>{
                 {1920, 1080, 120}, {1920, 1080, 240},
                 {1280, 720, 120},  {1280, 720, 240},
                 {3840, 2160, 30},  {3840, 2160, 60},
                 {2336, 1080, 30},  {2336, 1080, 60}}) {
            stype = -1;
            assert(op0->IsStreamsSupported(sm, make_fps_blob(fps, fps), {make_vid(1, w, h)}, stype) == 0);
            assert(stype == 0);
        }
        /* Rejected fake / out-of-spec rear HFR profiles */
        for (auto [mode, w, h, fps] : std::vector<std::tuple<int32_t, int32_t, int32_t, int32_t>>{
                 {sm, 1920, 1080, 960}, {sm, 1920, 1080, 480},
                 {sm, 3840, 2160, 120}, {sm, 3840, 2160, 240},
                 {sm, 2336, 1080, 120}, {vm, 1920, 1080, 120},
                 {vm, 1920, 1080, 240}}) {
            stype = -1;
            assert(op0->IsStreamsSupported(mode, make_fps_blob(fps, fps), {make_vid(1, w, h)}, stype) == 0);
            assert(stype == 2);
        }

        /* Empty infos list mode-level rear FPS guard (symmetric with front guard) */
        stype = -1;
        assert(op0->IsStreamsSupported(vm, make_fps_blob(960, 960), {}, stype) == 0 && stype == 2);
        stype = -1;
        assert(op0->IsStreamsSupported(vm, make_fps_blob(120, 120), {}, stype) == 0 && stype == 2);
        stype = -1;
        assert(op0->IsStreamsSupported(sm, make_fps_blob(960, 960), {}, stype) == 0 && stype == 2);
        stype = -1;
        assert(op0->IsStreamsSupported(sm, make_fps_blob(240, 240), {}, stype) == 0 && stype == 0);

        /* T5b: Rear CommitStreams HFR opMode 0x800D + fallback + 4K clamp + 720p@120 */
        auto commit_rear = [&](int32_t mode, int32_t w, int32_t h, int32_t fps) {
            StreamInfoLite pv{};
            pv.streamId_ = 10; pv.width_ = (w > 1920 ? 1920 : w); pv.height_ = (h > 1080 ? 1080 : h);
            pv.format_ = 24; pv.intent_ = DIJUN_STREAM_INTENT_PREVIEW;
            StreamInfoLite vd = make_vid(11, w, h);
            assert(op0->CreateStreams({pv, vd}) == 0);
            assert(dev0->UpdateSettings(make_fps_blob(fps, fps)) == 0);
            assert(op0->CommitStreams(mode, make_fps_blob(fps, fps)) == 0);
        };

        commit_rear(sm, 1920, 1080, 240);
        {
            auto hd = srv.hal_bridge().hw_diag();
            assert(hd.last_fps_max == 240);
            assert(hd.last_frame_duration_ns >= 4000000LL && hd.last_frame_duration_ns <= 4300000LL);
            assert(hd.last_hal_op_mode == 0x0001);
        }
        assert(op0->ReleaseStreams({10, 11}) == 0);

        /* Reject 0x800D -> auto-fallback to 0x8004; reject both 0x800D|0x8004 -> fallback to 0 */
        assert(fn_set_reject_mask != nullptr);
        {
            fn_set_reject_mask(0x1u); /* reject 0x800D */
            commit_rear(sm, 1280, 720, 120);
            auto hd = srv.hal_bridge().hw_diag();
            assert(hd.last_fps_max == 120);
            assert(hd.last_frame_duration_ns >= 8200000LL && hd.last_frame_duration_ns <= 8500000LL);
            assert(hd.last_hal_op_mode == 0x8004);
            assert(op0->ReleaseStreams({10, 11}) == 0);

            fn_set_reject_mask(0x3u); /* reject 0x800D and 0x8004 */
            commit_rear(sm, 1920, 1080, 120);
            hd = srv.hal_bridge().hw_diag();
            assert(hd.last_fps_max == 120);
            assert(hd.last_hal_op_mode == 0);
            fn_set_reject_mask(0u);
            assert(op0->ReleaseStreams({10, 11}) == 0);
        }

        /* Rear SLOW-MO 4K with stale 240fps setting MUST clamp safely to 60fps */
        commit_rear(sm, 3840, 2160, 240);
        {
            auto hd = srv.hal_bridge().hw_diag();
            assert(hd.last_fps_max == 60);
            assert(hd.last_frame_duration_ns >= 16500000LL && hd.last_frame_duration_ns <= 16800000LL);
        }
        assert(op0->ReleaseStreams({10, 11}) == 0);

        /* Rear SLOW-MO 4K@60 -> 1080p@240 (downsize + HFR tier up) MUST reconfigure into 0x0001 240fps! */
        commit_rear(sm, 1920, 1080, 240);
        {
            auto hd = srv.hal_bridge().hw_diag();
            assert(hd.last_fps_max == 240);
            assert(hd.last_hal_op_mode == 0x0001);
            assert(hd.last_frame_duration_ns >= 4000000LL && hd.last_frame_duration_ns <= 4300000LL);
        }
        assert(op0->ReleaseStreams({10, 11}) == 0);

        /* Rear SLOW-MO 4K@30 must preserve 30fps (NOT forced up to 60fps) */
        commit_rear(sm, 3840, 2160, 30);
        {
            auto hd = srv.hal_bridge().hw_diag();
            assert(hd.last_fps_max == 30);
            assert(hd.last_frame_duration_ns >= 33000000LL && hd.last_frame_duration_ns <= 33600000LL);
        }
        assert(op0->ReleaseStreams({10, 11}) == 0);

        /* Rear VIDEO(2) 1080p with stale 240fps setting MUST clamp safely to 60fps */
        commit_rear(vm, 1920, 1080, 240);
        {
            auto hd = srv.hal_bridge().hw_diag();
            assert(hd.last_fps_max == 60);
        }
        assert(op0->ReleaseStreams({10, 11}) == 0);

        /* Red-team case C: SLOW-MO 120 fallback to op=0 -> VIDEO 60 -> SLOW-MO 240 re-enters 0x800D */
        fn_set_reject_mask(0x3u);
        commit_rear(sm, 1920, 1080, 120);
        assert(srv.hal_bridge().hw_diag().last_hal_op_mode == 0);
        assert(op0->ReleaseStreams({10, 11}) == 0);
        fn_set_reject_mask(0u);
        commit_rear(vm, 1920, 1080, 60);
        assert(srv.hal_bridge().hw_diag().last_fps_max == 60);
        assert(op0->ReleaseStreams({10, 11}) == 0);
        commit_rear(sm, 1920, 1080, 240);
        assert(srv.hal_bridge().hw_diag().last_hal_op_mode == 0x0001);
        assert(srv.hal_bridge().hw_diag().last_fps_max == 240);
        assert(op0->ReleaseStreams({10, 11}) == 0);

        /* Red-team case D: direct bridge IPC 4K with raw 240fps -> downsize 1080p@240 MUST reconfigure to 0x800D! */
        {
            struct dijun_cam_settings raw_sm{};
            raw_sm.ae_mode = 1u; raw_sm.af_mode = 4u; raw_sm.awb_mode = 1u;
            raw_sm.capture_intent = 3u;
            raw_sm.operation_mode = OHOS_OP_MODE_SLOW_MOTION;
            raw_sm.fps_min = 240; raw_sm.fps_max = 240;
            assert(cli.UpdateSettings(raw_sm) == 0);
            assert(cli.ConfigureStreams(3840u, 2160u, 3840u, 2160u, false) == 0);
            /* hw_diag().last_fps_max preserves raw target_fps_max_ across ConfigureStreams;
             * verify actual applied HAL frame duration is clamped to 60fps (16.66ms) and opMode != 0x800D! */
            {
                auto hd4k = srv.hal_bridge().hw_diag();
                assert(hd4k.last_frame_duration_ns >= 16500000LL && hd4k.last_frame_duration_ns <= 16800000LL);
                assert(hd4k.last_hal_op_mode != 0x0001);
            }
            assert(cli.ConfigureStreams(1920u, 1080u, 1920u, 1080u, false) == 0);
            {
                auto hd1080 = srv.hal_bridge().hw_diag();
                assert(hd1080.last_fps_max == 240);
                assert(hd1080.last_frame_duration_ns >= 4000000LL && hd1080.last_frame_duration_ns <= 4300000LL);
                assert(hd1080.last_hal_op_mode == 0x0001);
            }
            /* Red-team case E (no-thrash reuse): repeated SLOW-MO 4K with raw 240fps MUST reuse stream! */
            assert(cli.ConfigureStreams(3840u, 2160u, 3840u, 2160u, false) == 0);
            MockStatsView ms_before{}, ms_after{};
            fn_get_stats(&ms_before);
            assert(cli.ConfigureStreams(3840u, 2160u, 3840u, 2160u, false) == 0);
            fn_get_stats(&ms_after);
            assert(ms_after.config_streams_calls == ms_before.config_streams_calls);

            /* Red-team case F: VIDEO 4K@60 -> PRO_VIDEO 4K (raw 240fps reuse) -> SLOW-MO 1080p@240
             * MUST NOT leak unclamped configured_fps_max_=240 during reuse and MUST enter 0x800D! */
            struct dijun_cam_settings st_v4k{};
            st_v4k.ae_mode = 1u; st_v4k.af_mode = 4u; st_v4k.awb_mode = 1u;
            st_v4k.capture_intent = 3u;
            st_v4k.operation_mode = OHOS_OP_MODE_VIDEO;
            st_v4k.fps_min = 60; st_v4k.fps_max = 60;
            assert(cli.UpdateSettings(st_v4k) == 0);
            assert(cli.ConfigureStreams(3840u, 2160u, 3840u, 2160u, false) == 0);
            st_v4k.operation_mode = OHOS_OP_MODE_PROFESSIONAL_VIDEO;
            st_v4k.fps_min = 240; st_v4k.fps_max = 240;
            assert(cli.UpdateSettings(st_v4k) == 0);
            assert(cli.ConfigureStreams(3840u, 2160u, 3840u, 2160u, false) == 0);
            assert(srv.hal_bridge().hw_diag().last_frame_duration_ns >= 16500000LL);
            assert(cli.UpdateSettings(raw_sm) == 0);
            assert(cli.ConfigureStreams(1920u, 1080u, 1920u, 1080u, false) == 0);
            {
                auto hd_re = srv.hal_bridge().hw_diag();
                assert(hd_re.last_hal_op_mode == 0x0001);
                assert(hd_re.last_frame_duration_ns >= 4000000LL && hd_re.last_frame_duration_ns <= 4300000LL);
            }

            /* Red-team case G: SLOW-MO 1080p@30 -> SLOW-MO 1080p@60 (same mode reuse) MUST update FPS to 60! */
            struct dijun_cam_settings st_sm30 = raw_sm;
            st_sm30.fps_min = 30; st_sm30.fps_max = 30;
            assert(cli.UpdateSettings(st_sm30) == 0);
            assert(cli.ConfigureStreams(1920u, 1080u, 1920u, 1080u, false) == 0);
            assert(srv.hal_bridge().hw_diag().last_frame_duration_ns >= 33000000LL);
            st_sm30.fps_min = 60; st_sm30.fps_max = 60;
            assert(cli.UpdateSettings(st_sm30) == 0);
            assert(cli.ConfigureStreams(1920u, 1080u, 1920u, 1080u, false) == 0);
            {
                auto hd60 = srv.hal_bridge().hw_diag();
                assert(hd60.last_frame_duration_ns >= 16500000LL && hd60.last_frame_duration_ns <= 16800000LL);
            }
        }

        /* T6: Rapid NIGHT -> SLOW-MO -> PHOTO -> PORTRAIT switching (empty modeSetting!) + leak guard */
        for (int round = 0; round < 3; ++round) {
            StreamInfoLite npv{};
            npv.streamId_ = 20; npv.width_ = 1440; npv.height_ = 1080;
            npv.format_ = 24; npv.intent_ = DIJUN_STREAM_INTENT_PREVIEW;
            StreamInfoLite nph{};
            nph.streamId_ = 21; nph.width_ = 4096; nph.height_ = 3072;
            nph.format_ = 24; nph.encodeType_ = 1; nph.intent_ = DIJUN_STREAM_INTENT_STILL_CAPTURE;
            assert(op0->CreateStreams({npv, nph}) == 0);
            auto nb = make_night_ctrl_blob(static_cast<uint8_t>(round % 3), 4000);
            assert(dev0->UpdateSettings(nb) == 0);
            assert(op0->CommitStreams(static_cast<int32_t>(OHOS_OP_MODE_NIGHT), nb) == 0);
            {
                auto hd_n = srv.hal_bridge().hw_diag();
                assert(hd_n.last_fps_max <= 30);
                assert(hd_n.last_max_exposure_ns >= 66000000LL);
                assert(hd_n.last_frame_duration_ns >= 33000000LL);
                MockMetaStatsView mms{};
                fn_get_meta_stats(&mms);
                assert(mms.last_fps_max <= 30);
            }
            (void)op0->CancelCapture(999); /* idempotent stop on unstarted capture */
            assert(op0->ReleaseStreams({20, 21}) == 0);
            assert(op0->ReleaseStreams({20, 21}) == 0); /* double release idempotent */

            commit_rear(sm, 1920, 1080, (round % 2 == 0) ? 120 : 240);
            assert(srv.hal_bridge().hw_diag().last_fps_max == ((round % 2 == 0) ? 120 : 240));
            assert(op0->ReleaseStreams({10, 11}) == 0);

            /* Switch SLOW-MO (120/240fps) -> PHOTO(1) with EMPTY modeSetting (real Camera.hap flow!) */
            assert(op0->CreateStreams({npv, nph}) == 0);
            assert(op0->CommitStreams(static_cast<int32_t>(OHOS_OP_MODE_CAPTURE), {}) == 0);
            {
                auto hd_p = srv.hal_bridge().hw_diag();
                assert(hd_p.last_fps_max <= 30);
                assert(hd_p.last_fps_min <= 15);
                assert(hd_p.last_frame_duration_ns >= 33000000LL);
                assert(hd_p.last_max_exposure_ns >= 66000000LL);
                assert(hd_p.last_hal_op_mode == 0);
                MockMetaStatsView mms{};
                fn_get_meta_stats(&mms);
                assert(mms.last_fps_max <= 30);
            }
            assert(op0->ReleaseStreams({20, 21}) == 0);

            /* Switch back to SLOW-MO 240 -> PORTRAIT(3) with EMPTY modeSetting */
            commit_rear(sm, 1920, 1080, 240);
            assert(op0->ReleaseStreams({10, 11}) == 0);
            assert(op0->CreateStreams({npv, nph}) == 0);
            assert(op0->CommitStreams(static_cast<int32_t>(OHOS_OP_MODE_PORTRAIT), {}) == 0);
            {
                auto hd_pt = srv.hal_bridge().hw_diag();
                assert(hd_pt.last_fps_max <= 30);
                assert(hd_pt.last_max_exposure_ns >= 66000000LL);
            }
            assert(op0->ReleaseStreams({20, 21}) == 0);
        }

        /* T5d: Rear SLOW-MO first-frame 0-FPS stall self-healing ladder (0x800D -> 0x8004 -> 0)
         * + FillFrameMeta clamped FPS on >1080p & PHOTO + direct IPC PHOTO stale-240 clamp */
        {
            const uint32_t sw = 1280u, sh = 720u, sstride = dijun_cam_align256(sw);
            const size_t ssz = static_cast<size_t>(sstride) * sh * 3u / 2u;
            int fd720 = static_cast<int>(syscall(SYS_memfd_create, "m5c_720", MFD_CLOEXEC));
            assert(fd720 >= 0 && ftruncate(fd720, static_cast<off_t>(ssz)) == 0);

            struct dijun_cam_settings sm240{};
            sm240.ae_mode = 1u; sm240.af_mode = 4u; sm240.awb_mode = 1u;
            sm240.capture_intent = 3u;
            sm240.operation_mode = OHOS_OP_MODE_SLOW_MOTION;
            sm240.fps_min = 240; sm240.fps_max = 240;

            /* 1) 0x0001 stalls -> auto-fallback to 0x8004 and deliver valid frame */
            fn_set_stall_mask(0x1u);
            assert(cli.UpdateSettings(sm240) == 0);
            assert(cli.ConfigureStreams(sw, sh, sw, sh, false) == 0);
            assert(srv.hal_bridge().hw_diag().last_hal_op_mode == 0x0001);
            struct dijun_cam_frame_meta fm{};
            assert(qframe_sync(cli, 1u, sw, sh, static_cast<uint32_t>(ssz), fd720, &fm, sstride) == 0);
            assert(srv.hal_bridge().hw_diag().last_hal_op_mode == 0x8004);
            {
                MockMetaStatsView mms{};
                fn_get_meta_stats(&mms);
                assert(mms.last_fps_max == 240 && mms.last_fps_min == 240);
            }

            /* 2) Switch to PHOTO(1) resets rear_slowmo_op_fallback_; also verify stale 240fps direct IPC clamp! */
            struct dijun_cam_settings ph_stale{};
            ph_stale.ae_mode = 1u; ph_stale.af_mode = 4u; ph_stale.awb_mode = 1u;
            ph_stale.capture_intent = 1u;
            ph_stale.operation_mode = OHOS_OP_MODE_CAPTURE;
            ph_stale.fps_min = 240; ph_stale.fps_max = 240;
            assert(cli.UpdateSettings(ph_stale) == 0);
            assert(cli.ConfigureStreams(sw, sh, sw, sh, false) == 0);
            struct dijun_cam_frame_meta fm_ph{};
            assert(qframe_sync(cli, 2u, sw, sh, static_cast<uint32_t>(ssz), fd720, &fm_ph, sstride) == 0);
            {
                MockMetaStatsView mms{};
                fn_get_meta_stats(&mms);
                assert(mms.last_fps_max == 30 && mms.last_fps_min == 15);
            }
            assert(srv.hal_bridge().hw_diag().last_frame_duration_ns >= 33000000LL);
            assert(srv.hal_bridge().hw_diag().last_max_exposure_ns >= 66000000LL);

            /* 3) Both 0x0001 & 0x8004 stall -> starts at 0x0001 (latch reset!) -> falls back to op=0 */
            fn_set_stall_mask(0x3u);
            assert(cli.UpdateSettings(sm240) == 0);
            assert(cli.ConfigureStreams(sw, sh, sw, sh, false) == 0);
            assert(srv.hal_bridge().hw_diag().last_hal_op_mode == 0x0001);
            assert(qframe_sync(cli, 3u, sw, sh, static_cast<uint32_t>(ssz), fd720, &fm, sstride) == 0);
            assert(srv.hal_bridge().hw_diag().last_hal_op_mode == 0);

            /* 4) >1080p (2336x1080) with raw 240fps MUST clamp active HAL request metadata to 60fps */
            fn_set_stall_mask(0u);
            const uint32_t ww = 2336u, wh = 1080u, wstride = dijun_cam_align256(ww);
            const size_t wsz = static_cast<size_t>(wstride) * wh * 3u / 2u;
            int fd2336 = static_cast<int>(syscall(SYS_memfd_create, "m5c_2336", MFD_CLOEXEC));
            assert(fd2336 >= 0 && ftruncate(fd2336, static_cast<off_t>(wsz)) == 0);
            assert(cli.ConfigureStreams(ww, wh, ww, wh, false) == 0);
            struct dijun_cam_frame_meta fm_w{};
            assert(qframe_sync(cli, 4u, ww, wh, static_cast<uint32_t>(wsz), fd2336, &fm_w, wstride) == 0);
            {
                MockMetaStatsView mms{};
                fn_get_meta_stats(&mms);
                assert(mms.last_fps_max == 60 && mms.last_fps_min == 60);
            }
            close(fd2336);

            /* 5) Secondary rear cam=2 (S5KJN1) 0x800D stall recovers via 0x8004 without blacklisting cam=2! */
            struct dijun_cam_acquire_resp acq2{};
            assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/2", 2u, &acq2) == 0);
            fn_set_stall_mask(0x1u);
            assert(cli.UpdateSettings(sm240) == 0);
            assert(cli.ConfigureStreams(sw, sh, sw, sh, false) == 0);
            assert(qframe_sync(cli, 5u, sw, sh, static_cast<uint32_t>(ssz), fd720, &fm, sstride) == 0);
            assert(srv.hal_bridge().hw_diag().last_hal_op_mode == 0x8004);
            assert(!srv.hal_bridge().IsSensorFailed(2u));
            fn_set_stall_mask(0u);
            (void)cli.ReleaseSession(0u);
            close(fd720);
        }
        dev0->Close();

        /* T5c: Front device/1 & device/5 SLOW-MO matrix (1080p/720p@120 allowed; 240 & 4K@120 rejected) */
        for (const char *fcid : {"device/1", "device/5"}) {
            OHOS::sptr<OHOS::HDI::HdiBase> fdev_base, fop_base;
            assert(host.OpenCamera_V1_7(fcid, nullptr, fdev_base) == 0);
            auto *fdev = static_cast<DijunCameraDeviceImpl *>(fdev_base.GetRefPtr());
            assert(fdev->GetStreamOperator_V1_5(nullptr, fop_base) == 0);
            auto *fop = static_cast<DijunStreamOperatorImpl *>(fop_base.GetRefPtr());

            stype = -1;
            assert(fop->IsStreamsSupported(sm, make_fps_blob(120, 120), {make_vid(1, 1280, 720)}, stype) == 0 && stype == 0);
            stype = -1;
            assert(fop->IsStreamsSupported(sm, make_fps_blob(60, 60), {make_vid(1, 2336, 1080)}, stype) == 0 && stype == 0);
            stype = -1;
            assert(fop->IsStreamsSupported(sm, make_fps_blob(240, 240), {make_vid(1, 1920, 1080)}, stype) == 0 && stype == 2);
            stype = -1;
            assert(fop->IsStreamsSupported(sm, make_fps_blob(120, 120), {make_vid(1, 3840, 2160)}, stype) == 0 && stype == 2);
            stype = -1;
            assert(fop->IsStreamsSupported(sm, make_fps_blob(240, 240), {}, stype) == 0 && stype == 2);
            fdev->Close();
        }

        cli.Disconnect();
    }

    __atomic_store_n(&stop_srv, 1, __ATOMIC_RELEASE);
    pthread_join(tid, nullptr);

    /* Direct Os4HalBridge check:
     *  (a) sensor_id=5u (device/5 front alias) MUST route to physical cam=1 (not rear cam=0!)
     *  (b) ApplyFpsToMetadataLocked hook MUST clamp stale [240,240] to [15,30] on rear PHOTO & NIGHT! */
    {
        Os4HalBridge br5;
        br5.Init(&pcfg);
        struct FpsHookRec {
            int32_t fmin;
            int32_t fmax;
            uint32_t calls;
        } hook_rec{0, 0, 0u};
        auto fps_hook = [](void *ctx, uint32_t /*tag*/, int32_t fmin, int32_t fmax) {
            auto *r = static_cast<FpsHookRec *>(ctx);
            r->fmin = fmin;
            r->fmax = fmax;
            ++r->calls;
        };
        br5.SetFpsUpdateHook(fps_hook, &hook_rec);
        struct dijun_cam_settings rst{};
        rst.ae_mode = 1u; rst.af_mode = 4u; rst.awb_mode = 1u;
        rst.capture_intent = 1u;
        rst.operation_mode = OHOS_OP_MODE_CAPTURE;
        rst.fps_min = 240; rst.fps_max = 240;
        br5.Update3ASettings(rst);
        assert(br5.ConfigureStream(0u, 1440u, 1080u, 4096u, 3072u) == 0);
        (void)br5.UpdateFpsRange(240, 240);
        assert(hook_rec.calls > 0u && hook_rec.fmin == 15 && hook_rec.fmax == 30);
        rst.operation_mode = OHOS_OP_MODE_NIGHT;
        br5.Update3ASettings(rst);
        (void)br5.UpdateFpsRange(240, 240);
        assert(hook_rec.fmin == 15 && hook_rec.fmax == 30);
        br5.SetFpsUpdateHook(nullptr, nullptr);

        struct dijun_cam_settings fst{};
        fst.ae_mode = 1u; fst.af_mode = 4u; fst.awb_mode = 1u;
        fst.capture_intent = 3u;
        fst.operation_mode = OHOS_OP_MODE_VIDEO;
        fst.fps_min = 60; fst.fps_max = 60;
        br5.Update3ASettings(fst);
        (void)br5.UpdateFpsRange(60, 60);
        assert(br5.ConfigureStream(5u, 1920u, 1080u, 1920u, 1080u) == 0);
        MockStatsView ms5{};
        fn_get_stats(&ms5);
        assert(ms5.last_cam_id == 1);
    }

    unsetenv("DIJUN_CAM_FIRST_FRAME_TIMEOUT_MS");
    dlclose(mh);

    const int fd_after = count_open_fds();
    assert(fd_before < 0 || fd_after <= fd_before + 1);
    printf("[MOD05-C-T5/T6] PASS: SLOW-MO HFR 120/240 (0x800D reject+stall ladder, reuse/no-thrash, empty-infos, device/5) & NIGHT/SLOW-MO/PHOTO/PORTRAIT switch clean (fds %d->%d)\n",
           fd_before, fd_after);
}

} // namespace

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "Usage: %s <mock_rcam_so> <work_dir>\n", argv[0]);
        return 2;
    }
    test_t1_profile_level_and_mirror_parity();
    test_t2_malformed_negative_cases();
    test_t3_spec_search_ability_builder_contract();
    test_t4_camera_profiles_json_cartesian_cross_check();
    test_t5_and_t6_slowmo_hfr_and_mode_switch(argv[1], argv[2]);
    printf("MOD05_CLOSURE_SPEC_SLOWMO_DOC_ALL_PASS\n");
    return 0;
}
