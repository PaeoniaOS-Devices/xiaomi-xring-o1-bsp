// SPDX-License-Identifier: Apache-2.0
/* Regression suite for FIX-R8-R8-LANE-D-CAMERA-VENC-20261217:
 *   T1: 0x20000043 (availableConfigurations) strictly contains only .130
 *       CameraAbilityBuilder::GetExecuteFunctions() (0x33bae8) 10-entry INT32/FLOAT
 *       whitelist across all 6 sensors x 21 modes; 0x20000000 and 0x50000003 stay
 *       flat BYTE(0) entries and are excluded from 0x20000043.
 *   T2: 0x0000000A (sketchEnableRatio) and 0x0000000B (sketchReferenceFovRatio) are
 *       present as FLOAT[2] = {-1.0f, -1.0f}; exact .130 GetAbilityInfo (0x1640ec)
 *       simulation yields empty results with zero errors for modes -1..30.
 *   T3: V1_7::CameraHostStub::OnRemoteRequest cmd 32 (GetAccessoryInfo) compat dispatch:
 *       valid token, malformed tokens, read_bool fail, write_u32 fail, null args,
 *       non-32 forwarding, null/self-recursion next guard, and ResolveNextSymPtr.
 *   T4: RateLimitAllow monotonic windowing, ts==0 clamp, out-of-order suppression,
 *       interval==0 passthrough, and 8-thread concurrent stress (TSan).
 *   T5: Build tag == "r8r8-cam-20261217" and W8A-1 ColorStyle/quickThumbnail sanity.
 */
#include "dijun_cam_compat_dispatch.h"
#include "cam_wire_protocol.h"
#include "jpeg_encoder.h"
#include "ohos_metadata_codec.h"

#include <assert.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <string>
#include <vector>

namespace {

using OHOS::Camera::MetaEntry;
using OHOS::Camera::OHOS_ABILITY_AVAILABLE_CONFIGURATIONS;
using OHOS::Camera::OHOS_ABILITY_COLOR_STYLE_AVAILABLE;
using OHOS::Camera::OHOS_ABILITY_COLOR_STYLE_DEFAULT_SETTINGS;
using OHOS::Camera::OHOS_ABILITY_COLOR_STYLE_SETTING_STRIDE;
using OHOS::Camera::OHOS_ABILITY_CUSTOM_COLOR_STYLES;
using OHOS::Camera::OHOS_ABILITY_SCENE_AVAILABLE_FILTER_TYPES;
using OHOS::Camera::OHOS_ABILITY_SKETCH_ENABLE_RATIO;
using OHOS::Camera::OHOS_ABILITY_SKETCH_REFERENCE_FOV_RATIO;
using OHOS::Camera::OHOS_ABILITY_STREAM_QUICK_THUMBNAIL_AVAILABLE;
using OHOS::Camera::OHOS_META_TYPE_BYTE;
using OHOS::Camera::OHOS_META_TYPE_FLOAT;
using OHOS::Camera::OHOS_META_TYPE_INT32;
using OHOS::Camera::OhosMetadataCodec;

bool IsInGetExecuteFunctionsWhitelist(uint32_t tag)
{
    static constexpr uint32_t kAllowed[10] = {
        0x10050004u, /* sceneZoomCap */
        0x2000001Bu, /* sceneMacroCap */
        0x20000033u, /* supportedNightSubModes */
        0x0000000Eu, /* availableColorSpaces */
        0x50000001u, /* sceneXmageSupportMode */
        0x20000036u, /* cameraAbilityModeSpec */
        0x10040005u, /* sceneFlashSupportiveModes */
        0x0000000Fu, /* nightModeSupportedExposureTime */
        0x0000000Au, /* sketchEnableRatio */
        0x0000000Bu, /* sketchReferenceFovRatio */
    };
    for (size_t i = 0u; i < 10u; ++i) {
        if (kAllowed[i] == tag) {
            return true;
        }
    }
    return false;
}

struct dijun_cam_sensor_desc MakeSensorDesc(uint32_t sid)
{
    struct dijun_cam_sensor_desc d{};
    d.sensor_id = sid;
    d.facing = (sid == 2u) ? 1u : 0u;
    d.orientation = (sid == 2u) ? 270 : 90;
    d.active_width = (sid == 2u) ? 6528u : 8192u;
    d.active_height = (sid == 2u) ? 4896u : 6144u;
    d.flash_available = (sid == 2u) ? 0u : 1u;
    return d;
}

/* Faithful simulation of .130 libcamera_framework.z.so GetAbilityInfo FLOAT branch (0x1640ec..0x164160, 0x1642e0). */
size_t SimulateGetAbilityInfoFloat(const float *arr, size_t count, int32_t mode)
{
    if (arr == nullptr || count < 2u) {
        return 0u;
    }
    size_t w9 = 0u;
    size_t w10 = 1u;
    while (w10 < count) {
        if (arr[w10] == -1.0f) {
            const size_t w21 = w10 - 1u;
            if (static_cast<int32_t>(arr[w21]) == -1) {
                if (static_cast<int32_t>(arr[w9]) == mode) {
                    const size_t w8 = w9 + 1u;
                    if (w8 > w21) {
                        return 0u;
                    }
                    return w21 - w8 + 1u;
                }
                w9 = w10 + 1u;
                w10 = w9 + 1u;
                continue;
            }
            w10 += 1u;
            continue;
        }
        w10 += 2u;
    }
    return 0u;
}

void TestT1AvailableConfigsAndFlatByteTags()
{
    for (uint32_t sid = 0u; sid < 6u; ++sid) {
        std::vector<uint8_t> blob;
        OhosMetadataCodec::BuildCameraAbility(MakeSensorDesc(sid), blob);
        assert(!blob.empty() && blob.size() <= 98304u);

        std::vector<MetaEntry> ents;
        assert(OhosMetadataCodec::DecodeEntries(blob, ents));

        const MetaEntry *e_filt = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_SCENE_AVAILABLE_FILTER_TYPES);
        assert(e_filt != nullptr && e_filt->data_type == OHOS_META_TYPE_BYTE && e_filt->count == 9u);
        for (uint8_t i = 0u; i < 9u; ++i) {
            assert(e_filt->raw[i] == i);
        }

        const MetaEntry *e_csa = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_COLOR_STYLE_AVAILABLE);
        assert(e_csa != nullptr && e_csa->data_type == OHOS_META_TYPE_BYTE &&
               e_csa->count == 1u && e_csa->raw[0] == 1u);

        const MetaEntry *e_ac = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_AVAILABLE_CONFIGURATIONS);
        assert(e_ac != nullptr && e_ac->data_type == OHOS_META_TYPE_INT32 && e_ac->count >= 21u * 9u);
        std::vector<int32_t> vals(e_ac->count);
        memcpy(vals.data(), e_ac->raw.data(), e_ac->count * sizeof(int32_t));

        size_t pos = 0u;
        size_t mode_cnt = 0u;
        while (pos < vals.size()) {
            size_t end = pos;
            while (end + 1u < vals.size() && !(vals[end] == -1 && vals[end + 1u] == -1)) {
                ++end;
            }
            assert(end + 1u < vals.size());
            assert(end >= pos + 3u);
            const int32_t mode = vals[pos];
            const int32_t spec = vals[pos + 1u];
            assert(mode >= 0 && spec == 0);
            for (size_t k = pos + 2u; k < end; ++k) {
                const uint32_t t = static_cast<uint32_t>(vals[k]);
                assert(t != OHOS_ABILITY_SCENE_AVAILABLE_FILTER_TYPES);
                assert(t != OHOS_ABILITY_COLOR_STYLE_AVAILABLE);
                assert(IsInGetExecuteFunctionsWhitelist(t));
            }
            ++mode_cnt;
            pos = end + 2u;
        }
        assert(mode_cnt == 21u);
    }
    printf("[T1] PASS: 6 sensors x 21 modes avail_configs strictly in .130 whitelist; 0x20000000/0x50000003 remain BYTE\n");
}

void TestT2SketchTags()
{
    for (uint32_t sid = 0u; sid < 6u; ++sid) {
        std::vector<uint8_t> blob;
        OhosMetadataCodec::BuildCameraAbility(MakeSensorDesc(sid), blob);
        std::vector<MetaEntry> ents;
        assert(OhosMetadataCodec::DecodeEntries(blob, ents));

        const uint32_t tags[2] = {OHOS_ABILITY_SKETCH_ENABLE_RATIO, OHOS_ABILITY_SKETCH_REFERENCE_FOV_RATIO};
        for (size_t ti = 0u; ti < 2u; ++ti) {
            const MetaEntry *e = OhosMetadataCodec::FindEntry(ents, tags[ti]);
            assert(e != nullptr && e->data_type == OHOS_META_TYPE_FLOAT && e->count == 2u);
            float f[2]{};
            memcpy(f, e->raw.data(), sizeof(f));
            assert(f[0] == -1.0f && f[1] == -1.0f);
            for (int32_t m = -1; m <= 30; ++m) {
                assert(SimulateGetAbilityInfoFloat(f, 2u, m) == 0u);
            }
        }
    }
    printf("[T2] PASS: sketch tags 0x0A/0x0B present as FLOAT[2]={-1,-1}; GetAbilityInfo empty for modes -1..30\n");
}

struct FakeParcel {
    std::u16string token;
    bool has_bool = true;
    bool bool_val = false;
    bool bool_read = false;
    bool write_ok = true;
    std::vector<uint32_t> written_u32;
};

bool FakeReadToken(void *data, char16_t *buf, size_t cap, size_t *out_len)
{
    auto *p = static_cast<FakeParcel *>(data);
    *out_len = p->token.size();
    if (p->token.size() > cap) {
        return false;
    }
    if (!p->token.empty()) {
        memcpy(buf, p->token.data(), p->token.size() * sizeof(char16_t));
    }
    return true;
}

bool FakeReadBool(void *data, bool *out_val)
{
    auto *p = static_cast<FakeParcel *>(data);
    if (!p->has_bool) {
        return false;
    }
    p->bool_read = true;
    *out_val = p->bool_val;
    return true;
}

bool FakeWriteU32(void *reply, uint32_t val)
{
    auto *p = static_cast<FakeParcel *>(reply);
    if (!p->write_ok) {
        return false;
    }
    p->written_u32.push_back(val);
    return true;
}

static uint32_t g_next_calls = 0u;
static uint32_t g_last_next_code = 0u;
static int32_t g_next_ret = 12345;

int32_t FakeSelfFn(void *, uint32_t, void *, void *, void *)
{
    return -7777;
}

int32_t FakeNextFn(void *, uint32_t code, void *, void *, void *)
{
    ++g_next_calls;
    g_last_next_code = code;
    return g_next_ret;
}

static uintptr_t g_lookup_ret = 0u;
static uint32_t g_lookup_calls = 0u;

uintptr_t FakeLookup(void *)
{
    __atomic_add_fetch(&g_lookup_calls, 1u, __ATOMIC_RELAXED);
    return g_lookup_ret;
}

void TestT3Cmd32DispatchAndNextResolver()
{
    using namespace dijun_cam_compat;
    const ParcelOps ops = {FakeReadToken, FakeReadBool, FakeWriteU32};
    int dummy_self = 1;
    int dummy_opt = 2;

    /* Valid cmd 32 with flag=false and flag=true */
    for (int fv = 0; fv <= 1; ++fv) {
        FakeParcel req{};
        req.token = u"ohos.hdi.camera.v1_7.ICameraHost";
        req.bool_val = (fv != 0);
        FakeParcel rep{};
        g_next_calls = 0u;
        bool miss = true;
        int32_t rc = DispatchCameraHostV17OnRemoteRequest(
            &dummy_self, 32u, &req, &rep, &dummy_opt, &ops, FakeSelfFn, FakeNextFn, &miss);
        assert(rc == kHdfSuccess && !miss && g_next_calls == 0u);
        assert(req.bool_read && rep.written_u32.size() == 1u && rep.written_u32[0] == 0u);
    }

    /* Invalid tokens (empty, wrong version, prefix, suffix) */
    const std::u16string bad_tokens[] = {
        u"",
        u"ohos.hdi.camera.v1_6.ICameraHost",
        u"ohos.hdi.camera.v1_7.ICameraHos",
        u"ohos.hdi.camera.v1_7.ICameraHostX",
    };
    for (const auto &bt : bad_tokens) {
        FakeParcel req{};
        req.token = bt;
        FakeParcel rep{};
        int32_t rc = DispatchCameraHostV17OnRemoteRequest(
            &dummy_self, 32u, &req, &rep, &dummy_opt, &ops, FakeSelfFn, FakeNextFn, nullptr);
        assert(rc == kHdfErrInvalidParam && !req.bool_read && rep.written_u32.empty());
    }

    /* read_bool failure */
    {
        FakeParcel req{};
        req.token = u"ohos.hdi.camera.v1_7.ICameraHost";
        req.has_bool = false;
        FakeParcel rep{};
        int32_t rc = DispatchCameraHostV17OnRemoteRequest(
            &dummy_self, 32u, &req, &rep, &dummy_opt, &ops, FakeSelfFn, FakeNextFn, nullptr);
        assert(rc == kHdfErrInvalidParam && rep.written_u32.empty());
    }

    /* write_u32 failure */
    {
        FakeParcel req{};
        req.token = u"ohos.hdi.camera.v1_7.ICameraHost";
        FakeParcel rep{};
        rep.write_ok = false;
        int32_t rc = DispatchCameraHostV17OnRemoteRequest(
            &dummy_self, 32u, &req, &rep, &dummy_opt, &ops, FakeSelfFn, FakeNextFn, nullptr);
        assert(rc == kHdfErrInvalidParam && rep.written_u32.empty());
    }

    /* Null arguments on cmd 32 */
    {
        FakeParcel req{}, rep{};
        assert(DispatchCameraHostV17OnRemoteRequest(nullptr, 32u, &req, &rep, &dummy_opt, &ops, FakeSelfFn, FakeNextFn, nullptr) == kHdfErrInvalidParam);
        assert(DispatchCameraHostV17OnRemoteRequest(&dummy_self, 32u, nullptr, &rep, &dummy_opt, &ops, FakeSelfFn, FakeNextFn, nullptr) == kHdfErrInvalidParam);
        assert(DispatchCameraHostV17OnRemoteRequest(&dummy_self, 32u, &req, nullptr, &dummy_opt, &ops, FakeSelfFn, FakeNextFn, nullptr) == kHdfErrInvalidParam);
        assert(DispatchCameraHostV17OnRemoteRequest(&dummy_self, 32u, &req, &rep, &dummy_opt, nullptr, FakeSelfFn, FakeNextFn, nullptr) == kHdfErrInvalidParam);
    }

    /* Non-32 forwarded verbatim */
    {
        FakeParcel req{}, rep{};
        const uint32_t codes[] = {0u, 1u, 15u, 31u, 33u, 0xFFFFFFFFu};
        for (uint32_t c : codes) {
            g_next_calls = 0u;
            g_last_next_code = 999u;
            g_next_ret = static_cast<int32_t>(c ^ 0x5Au);
            bool miss = true;
            int32_t rc = DispatchCameraHostV17OnRemoteRequest(
                &dummy_self, c, &req, &rep, &dummy_opt, &ops, FakeSelfFn, FakeNextFn, &miss);
            assert(rc == g_next_ret && !miss && g_next_calls == 1u && g_last_next_code == c);
        }
    }

    /* Null and self-recursion blocked Fail-Closed */
    {
        FakeParcel req{}, rep{};
        bool miss = false;
        assert(DispatchCameraHostV17OnRemoteRequest(&dummy_self, 0u, &req, &rep, &dummy_opt, &ops, FakeSelfFn, nullptr, &miss) == kHdfFailure && miss);
        miss = false;
        assert(DispatchCameraHostV17OnRemoteRequest(&dummy_self, 5u, &req, &rep, &dummy_opt, &ops, FakeSelfFn, FakeSelfFn, &miss) == kHdfFailure && miss);
    }

    /* ResolveNextSymPtr caching, self-block, null-block */
    {
        uintptr_t cache = 0u;
        g_lookup_ret = 0x123400u;
        g_lookup_calls = 0u;
        assert(ResolveNextSymPtr(&cache, 0x555500u, FakeLookup, nullptr) == 0x123400u);
        assert(ResolveNextSymPtr(&cache, 0x555500u, FakeLookup, nullptr) == 0x123400u);
        assert(g_lookup_calls == 1u);

        cache = 0u;
        g_lookup_ret = 0x555500u;
        assert(ResolveNextSymPtr(&cache, 0x555500u, FakeLookup, nullptr) == 0u);
        assert(cache == 1u);

        cache = 0u;
        g_lookup_ret = 0u;
        assert(ResolveNextSymPtr(&cache, 0x555500u, FakeLookup, nullptr) == 0u);
        assert(cache == 1u);
    }
    printf("[T3] PASS: cmd 32 GetAccessoryInfo dispatch + forwarding + self/null Fail-Closed guards\n");
}

struct RlCtx {
    uint64_t *last_ns;
    uint32_t *allowed_cnt;
    uint32_t tid;
};

void *RlWorker(void *arg)
{
    auto *ctx = static_cast<RlCtx *>(arg);
    for (uint64_t i = 0u; i < 5000u; ++i) {
        const uint64_t now = 1000ULL + i * 10ULL + ctx->tid;
        if (dijun_cam_compat::RateLimitAllow(ctx->last_ns, now, 1000ULL)) {
            __atomic_add_fetch(ctx->allowed_cnt, 1u, __ATOMIC_RELAXED);
        }
    }
    return nullptr;
}

void TestT4RateLimiter()
{
    using dijun_cam_compat::RateLimitAllow;
    assert(!RateLimitAllow(nullptr, 100ULL, 10ULL));

    uint64_t last = 0ULL;
    assert(RateLimitAllow(&last, 0ULL, 100ULL)); /* ts==0 clamped to 1 */
    assert(last == 1ULL);
    assert(!RateLimitAllow(&last, 50ULL, 100ULL));
    assert(!RateLimitAllow(&last, 100ULL, 100ULL));
    assert(RateLimitAllow(&last, 101ULL, 100ULL));
    assert(last == 101ULL);
    assert(!RateLimitAllow(&last, 90ULL, 100ULL)); /* out-of-order suppressed */
    assert(last == 101ULL);

    /* interval == 0 always allows monotonic */
    assert(RateLimitAllow(&last, 101ULL, 0ULL));
    assert(RateLimitAllow(&last, 102ULL, 0ULL));

    /* 8-thread TSan stress */
    uint64_t shared_last = 0ULL;
    uint32_t shared_allowed = 0u;
    pthread_t th[8]{};
    RlCtx ctx[8]{};
    for (uint32_t i = 0u; i < 8u; ++i) {
        ctx[i] = {&shared_last, &shared_allowed, i};
        assert(pthread_create(&th[i], nullptr, RlWorker, &ctx[i]) == 0);
    }
    for (uint32_t i = 0u; i < 8u; ++i) {
        pthread_join(th[i], nullptr);
    }
    assert(shared_allowed >= 1u && shared_allowed <= 60u);
    printf("[T4] PASS: RateLimitAllow monotonic + 8-thread TSan stress (allowed=%u)\n", shared_allowed);
}

void TestT5BuildTagAndW8A1Sanity()
{
    assert(strcmp(dijun_cam_build_tag(), "r8r8-cam-20261217") == 0);
    std::vector<uint8_t> blob;
    OhosMetadataCodec::BuildCameraAbility(MakeSensorDesc(0u), blob);
    std::vector<MetaEntry> ents;
    assert(OhosMetadataCodec::DecodeEntries(blob, ents));

    const MetaEntry *e_stride = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_COLOR_STYLE_SETTING_STRIDE);
    assert(e_stride != nullptr && e_stride->data_type == OHOS_META_TYPE_BYTE && e_stride->count == 1u && e_stride->raw[0] == 7u);
    /* W8A-1 (R8-r7 0003) intentionally sets quickThumbnailAvailable=0 to suppress unmerged single-stage thumbs. */
    const MetaEntry *e_qt = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_STREAM_QUICK_THUMBNAIL_AVAILABLE);
    assert(e_qt != nullptr && e_qt->data_type == OHOS_META_TYPE_BYTE && e_qt->count == 1u && e_qt->raw[0] == 0u);
    const MetaEntry *e_cs = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_CUSTOM_COLOR_STYLES);
    assert(e_cs != nullptr && e_cs->data_type == OHOS_META_TYPE_INT32 && e_cs->count == 4u);
    const MetaEntry *e_def = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_COLOR_STYLE_DEFAULT_SETTINGS);
    assert(e_def != nullptr && e_def->data_type == OHOS_META_TYPE_FLOAT && e_def->count == 35u);
    printf("[T5] PASS: build_tag=%s and W8A-1 tags intact\n", dijun_cam_build_tag());
}

} // namespace

int main()
{
    TestT1AvailableConfigsAndFlatByteTags();
    TestT2SketchTags();
    TestT3Cmd32DispatchAndNextResolver();
    TestT4RateLimiter();
    TestT5BuildTagAndW8A1Sanity();
    printf("FIX_R8_R8_LANE_D_CAMERA_VENC_ALL_PASS tag=%s\n", dijun_cam_build_tag());
    return 0;
}
