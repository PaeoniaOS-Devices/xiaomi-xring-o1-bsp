// SPDX-License-Identifier: Apache-2.0
// test_wave_h1b_cs40l26_rtp.cpp - Wave H1-B 3-mode host sanitizer verification suite for
// CS40L26 stock odm:/firmware/*_RTP.bin library loading, effect ID mapping, safety clamping,
// adversarial rejection, and ValidateDispatchSafetyGuard() compliance across ALL real waveforms.
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "cs40l26_evdev.h"
#include "cs40l26_rtp_lib.h"
#include "dijun_vibrator_sys.h"

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <pthread.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

using namespace dijun_vib;
using namespace OHOS::HDI::Vibrator::V1_1;

static std::atomic<int> g_pass{0};
static std::atomic<int> g_fail{0};

#define RCHECK(cond, msg) do { \
    if (cond) { g_pass.fetch_add(1, std::memory_order_relaxed); } \
    else { g_fail.fetch_add(1, std::memory_order_relaxed); \
           std::fprintf(stderr, "[RTP_FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); } \
} while (0)

static int count_fds()
{
    DIR *d = ::opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    while (struct dirent *de = ::readdir(d)) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') ++n;
    }
    ::closedir(d);
    return n;
}

static void rm_tree(const std::string &path)
{
    struct stat st {};
    if (::lstat(path.c_str(), &st) != 0) return;
    if (!S_ISDIR(st.st_mode)) { (void)::unlink(path.c_str()); return; }
    DIR *d = ::opendir(path.c_str());
    if (!d) return;
    while (struct dirent *de = ::readdir(d)) {
        if (::strcmp(de->d_name, ".") == 0 || ::strcmp(de->d_name, "..") == 0) continue;
        rm_tree(path + "/" + de->d_name);
    }
    ::closedir(d);
    (void)::rmdir(path.c_str());
}

struct RtpTsanArg {
    Cs40l26EvdevEngine *eng;
    int tid;
};

static void *rtp_tsan_worker(void *p)
{
    auto *a = static_cast<RtpTsanArg *>(p);
    static const char *kNames[] = {
        "rtp_0", "rtp_217", "rtp_404", "rtp_521",
        "haptic.rtp.click", "haptic.rtp.camera_shutter", "haptic.rtp.fingerprint_unlock",
        "haptic.camera.click", "haptic.camera.shutter", "haptic.nfc.card",
        "haptic.fingerprint.fail", "haptic.charging.wireless",
        "rtp_11", "rtp_9999"
    };
    for (int i = 0; i < 30; ++i) {
        HdfEffectInfoVdi info {};
        const char *nm = kNames[(i + a->tid) % (sizeof(kNames) / sizeof(kNames[0]))];
        (void)a->eng->GetEffectInfo(nm, info);
        (void)a->eng->GetLoadedRtpCount();
        if ((i & 3) == 0) {
            (void)a->eng->GetActiveProfile();
        }
    }
    return nullptr;
}

int main(int argc, char **argv)
{
    const char *real_rtp_dir = (argc >= 2) ? argv[1] : nullptr;
    int fd0 = count_fds();

    /* 1. Filename & Effect ID parser edge cases */
    int32_t id = -1;
    char name[64] = {0};
    uint32_t sr = 0U;
    RCHECK(RtpLibrary::ParseFilename("0_click_P_RTP.bin", id, name, sizeof(name), sr) &&
           id == 0 && ::strcmp(name, "click") == 0 && sr == 24000U, "parse 0_click_P_RTP.bin");
    RCHECK(RtpLibrary::ParseFilename("404_RTP.bin", id, name, sizeof(name), sr) &&
           id == 404 && sr == 24000U, "parse bare 404_RTP.bin");
    RCHECK(RtpLibrary::ParseFilename("521_AcousticGuitar_48KHz_P_RTP.bin", id, name, sizeof(name), sr) &&
           id == 521 && sr == 48000U, "parse 48KHz tag");
    RCHECK(RtpLibrary::ParseFilename("123_myEffect_24KHz_P_1.0_RTP.bin", id, name, sizeof(name), sr) &&
           id == 123 && ::strcmp(name, "myEffect") == 0 && sr == 24000U, "parse optional _1.0 version tag");
    RCHECK(!RtpLibrary::ParseFilename("../0_click_RTP.bin", id, name, sizeof(name), sr), "reject traversal");
    RCHECK(!RtpLibrary::ParseFilename("cs40l26.wmfw", id, name, sizeof(name), sr), "reject Cirrus wmfw");
    RCHECK(!RtpLibrary::ParseFilename("abc_click_RTP.bin", id, name, sizeof(name), sr), "reject non-numeric id");
    RCHECK(!RtpLibrary::ParseFilename("99999_huge_RTP.bin", id, name, sizeof(name), sr), "reject >kMaxEffectId");

    RCHECK(RtpLibrary::ResolveEffectId("rtp_0", id) && id == 0, "resolve rtp_0");
    RCHECK(RtpLibrary::ResolveEffectId("haptic.rtp.217", id) && id == 217, "resolve haptic.rtp.217");
    RCHECK(RtpLibrary::ResolveEffectId("xiaomi.rtp.521", id) && id == 521, "resolve xiaomi.rtp.521");
    RCHECK(RtpLibrary::ResolveEffectId("effect_rtp_404", id) && id == 404, "resolve effect_rtp_404");
    RCHECK(RtpLibrary::ResolveEffectId("haptic.rtp.camera_shutter", id) && id == 217, "resolve alias camera_shutter");
    RCHECK(RtpLibrary::ResolveEffectId("haptic.rtp.fingerprint_unlock", id) && id == 210, "resolve alias fp_unlock");
    RCHECK(!RtpLibrary::ResolveEffectId("rtp_-1", id), "reject negative rtp_-1");
    RCHECK(!RtpLibrary::ResolveEffectId("rtp_99999", id), "reject out-of-range rtp_99999");
    RCHECK(!RtpLibrary::ResolveEffectId("rtp_12abc", id), "reject trailing alpha");
    RCHECK(!RtpLibrary::ResolveEffectId("haptic.clock.timer", id), "standard OHOS preset NOT hijacked by RTP");
    RCHECK(RtpLibrary::ResolveOhosSceneId("haptic.camera.click", id) && id == 217, "OHOS scene camera.click -> 217");
    RCHECK(RtpLibrary::ResolveOhosSceneId("haptic.charging", id) && id == 74, "OHOS scene charging -> 74");
    RCHECK(RtpLibrary::ResolveOhosSceneId("haptic.charging.wireless", id) && id == 75, "OHOS scene wireless charging -> 75");
    RCHECK(RtpLibrary::ResolveOhosSceneId("haptic.fingerprint.unlock_success", id) && id == 210, "OHOS scene fp unlock -> 210");
    RCHECK(RtpLibrary::ResolveOhosSceneId("haptic.allscreen.slip_back", id) && id == 162, "OHOS scene slip_back -> 162");
    RCHECK(!RtpLibrary::ResolveOhosSceneId("haptic.clock.timer", id), "OHOS scene does not hijack clock.timer");
    RCHECK(!RtpLibrary::ResolveOhosSceneId("haptic.keyboard.click", id), "OHOS scene preserves crisp keyboard PWLE");

    /* 2. Synthetic adversarial directory: symlink, 0-byte, clipping full-scale 127 PCM, ultra-long duration */
    const char *base = ::getenv("DIJUN_TEST_TMPDIR");
    if (!base || !base[0]) base = ::getenv("TMPDIR");
    if (!base || !base[0]) base = ".";
    char tmpl[256];
    ::snprintf(tmpl, sizeof(tmpl), "%s/rtp_adv_XXXXXX", base);
    char *adv_dir = ::mkdtemp(tmpl);
    RCHECK(adv_dir != nullptr, "mkdtemp adv_dir");
    if (adv_dir != nullptr) {
        /* 0-byte placeholder */
        int zfd = ::open((std::string(adv_dir) + "/11_ringTone4_RTP.bin").c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (zfd >= 0) ::close(zfd);
        /* Symlink attack */
        (void)::symlink("/etc/passwd", (std::string(adv_dir) + "/77_evil_RTP.bin").c_str());
        /* Extreme full-scale +127/-128 square wave (10 seconds = 240000 bytes) */
        std::vector<int8_t> extreme(240000, 0);
        for (size_t i = 0; i < extreme.size(); ++i) {
            extreme[i] = ((i / 90U) & 1U) ? 127 : -128; // ~133 Hz full-scale clipping
        }
        int efd = ::open((std::string(adv_dir) + "/5_heavyClick_P_RTP.bin").c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (efd >= 0) {
            (void)::write(efd, extreme.data(), extreme.size());
            ::close(efd);
        }

        RtpLibrary adv_lib;
        size_t loaded = adv_lib.LoadFromDirectory(adv_dir);
        RCHECK(loaded == 2U, "symlink rejected; only 2 regular RTP files indexed");
        RCHECK(adv_lib.FindById(77) == nullptr, "symlink 77_evil_RTP.bin rejected by O_NOFOLLOW");
        RCHECK(adv_lib.FindById(11) != nullptr && adv_lib.FindById(11)->is_placeholder, "0-byte flagged placeholder");
        RCHECK(adv_lib.FindById(5) != nullptr && !adv_lib.FindById(5)->is_placeholder &&
               adv_lib.FindById(5)->duration_ms == RtpLibrary::kMaxDurationMs,
               "10s RTP clamped to kMaxDurationMs (3000ms)");

        std::vector<int8_t> pcm_out(RtpLibrary::kMaxPcmReadBytes, 0);
        size_t got_len = 0;
        uint32_t got_sr = 0;
        RCHECK(!adv_lib.ReadPcmBounded(11, pcm_out.data(), pcm_out.size(), got_len, got_sr),
               "ReadPcmBounded rejects 0-byte placeholder");
        RCHECK(adv_lib.ReadPcmBounded(5, pcm_out.data(), pcm_out.size(), got_len, got_sr) &&
               got_len == RtpLibrary::kMaxPcmReadBytes, "ReadPcmBounded caps at 72000 B (3.0s)");

        int16_t pwle_s16[96] = {0};
        uint32_t pwle_len = 0, pwle_ms = 0;
        RCHECK(RtpLibrary::EncodeRtpPcmToSafePwle(pcm_out.data(), got_len, got_sr, 100U, 519U,
                                                  99U /* attempt >64% */, 99999U /* attempt >3000ms */,
                                                  10U /* attempt <18 qms brake */,
                                                  pwle_s16, 96U, pwle_len, pwle_ms),
               "EncodeRtpPcmToSafePwle clamps extreme inputs safely");
        RCHECK(pwle_ms <= RtpLibrary::kMaxDurationMs, "PWLE duration strictly <= 3000ms including CLAB tail");

        /* Unipolar +50/0 pulsing PCM has zero true bipolar crossings -> falls back to cal_f0 */
        std::vector<int8_t> unipolar(2400, 0);
        for (size_t i = 0; i < unipolar.size(); ++i) {
            unipolar[i] = (i & 1U) ? 50 : 0;
        }
        uint32_t uni_len = 0, uni_ms = 0;
        int16_t uni_s16[96] = {0};
        RCHECK(RtpLibrary::EncodeRtpPcmToSafePwle(unipolar.data(), unipolar.size(), 24000U, 100U, 519U,
                                                  64U, 1000U, 22U, uni_s16, 96U, uni_len, uni_ms),
               "unipolar PCM encodes safely");
        /* Extract first segment's Q10.2 freq word from bytes [24..27]: must equal cal_f0 (519) */
        uint8_t *ub = reinterpret_cast<uint8_t *>(uni_s16);
        uint32_t seg0_lo = (static_cast<uint32_t>(ub[25]) << 16) |
                           (static_cast<uint32_t>(ub[26]) << 8) |
                           static_cast<uint32_t>(ub[27]);
        uint16_t seg0_fq = static_cast<uint16_t>((seg0_lo >> 4) & 0x0FFFU);
        RCHECK(seg0_fq == 519U, "unipolar +50/0 decay yields 0 bipolar ZC -> cal_f0 preserved");

        struct ff_effect eff {};
        eff.type = FF_PERIODIC;
        eff.id = -1;
        eff.direction = 0x0000U;
        eff.replay.length = static_cast<uint16_t>(pwle_ms);
        eff.u.periodic.waveform = FF_CUSTOM;
        eff.u.periodic.custom_len = pwle_len;
        eff.u.periodic.custom_data = pwle_s16;
        uint8_t g = 100U;
        RCHECK(Cs40l26EvdevEngine::ValidateDispatchSafetyGuard(eff, g),
               "extreme clipping RTP PWLE passes strict Layer-2 ValidateDispatchSafetyGuard (<=64% VBST + CLAB)");

        /* Tiny 1-byte / 3-byte and all-zero silent PCM inputs MUST encode cleanly & pass safety guard */
        static const int8_t kTiny1[1] = {42};
        static const int8_t kTiny3[3] = {80, -80, 40};
        std::vector<int8_t> silent(240, 0);
        const struct {
            const int8_t *pcm;
            size_t len;
            const char *label;
        } kEdgePcms[] = {
            {kTiny1, sizeof(kTiny1), "tiny 1-byte PCM"},
            {kTiny3, sizeof(kTiny3), "tiny 3-byte PCM"},
            {silent.data(), silent.size(), "all-zero silent PCM"},
        };
        for (const auto &ep : kEdgePcms) {
            int16_t es16[96] = {0};
            uint32_t elen = 0, ems = 0;
            bool ok_enc = RtpLibrary::EncodeRtpPcmToSafePwle(
                ep.pcm, ep.len, 24000U, 100U, 519U, 64U, 1000U, 22U, es16, 96U, elen, ems);
            struct ff_effect eeff {};
            eeff.type = FF_PERIODIC;
            eeff.id = -1;
            eeff.direction = 0x0000U;
            eeff.replay.length = static_cast<uint16_t>(ems);
            eeff.u.periodic.waveform = FF_CUSTOM;
            eeff.u.periodic.custom_len = elen;
            eeff.u.periodic.custom_data = es16;
            uint8_t eg = 100U;
            RCHECK(ok_enc && Cs40l26EvdevEngine::ValidateDispatchSafetyGuard(eeff, eg), ep.label);
        }

        rm_tree(adv_dir);
    }

    /* 3. Exhaustive verification against ALL 205 real stock odm.img *_RTP.bin waveforms */
    if (real_rtp_dir != nullptr && real_rtp_dir[0] != '\0') {
        RtpLibrary real_lib;
        size_t total = real_lib.LoadFromDirectory(real_rtp_dir);
        size_t non_empty = real_lib.NonEmptyCount();
        std::printf("REAL_ODM_RTP_LOADED total=%zu non_empty=%zu placeholders=%zu\n",
                    total, non_empty, total - non_empty);
        RCHECK(total == 205U, "exact 205 stock odm.img *_RTP.bin files loaded");
        RCHECK(non_empty == 195U, "exact 195 non-empty stock PCM waveforms loaded");
        RCHECK(real_lib.FindById(0) != nullptr && real_lib.FindById(217) != nullptr &&
               real_lib.FindById(404) != nullptr && real_lib.FindById(521) != nullptr,
               "boundary IDs 0, 217, 404, 521 all indexed");

        std::vector<int8_t> pcm_buf(RtpLibrary::kMaxPcmReadBytes, 0);
        size_t verified_ok = 0;
        size_t verified_placeholder = 0;
        for (size_t i = 0; i < total; ++i) {
            const RtpCatalogEntry *ent = real_lib.EntryAt(i);
            if (!ent) continue;
            if (ent->is_placeholder) {
                ++verified_placeholder;
                continue;
            }
            size_t plen = 0;
            uint32_t psr = 0;
            if (!real_lib.ReadPcmBounded(ent->effect_id, pcm_buf.data(), pcm_buf.size(), plen, psr)) {
                RCHECK(false, "ReadPcmBounded failed on real stock RTP");
                continue;
            }
            int16_t s16[96] = {0};
            uint32_t slen = 0, dur_ms = 0;
            bool enc = RtpLibrary::EncodeRtpPcmToSafePwle(
                pcm_buf.data(), plen, psr, 100U, 519U, 64U, RtpLibrary::kMaxDurationMs, 22U,
                s16, 96U, slen, dur_ms);
            struct ff_effect eff {};
            eff.type = FF_PERIODIC;
            eff.id = -1;
            eff.direction = 0x0000U;
            eff.replay.length = static_cast<uint16_t>(dur_ms);
            eff.u.periodic.waveform = FF_CUSTOM;
            eff.u.periodic.custom_len = slen;
            eff.u.periodic.custom_data = s16;
            uint8_t g = 100U;
            bool guard_ok = enc && Cs40l26EvdevEngine::ValidateDispatchSafetyGuard(eff, g);
            if (guard_ok) {
                ++verified_ok;
            } else {
                std::fprintf(stderr, "[RTP_FAIL] stock id=%d (%s) failed encode/safety guard\n",
                             ent->effect_id, ent->filename);
                g_fail.fetch_add(1, std::memory_order_relaxed);
            }
        }
        RCHECK(verified_ok == 195U && verified_placeholder == 10U,
               "ALL 195/195 real stock odm.img RTP waveforms transcode & pass Layer-2 CS40L26 safety guard");

        /* 3b. Exhaustive 10/10 zero-byte placeholder verification (11..20_ringTone4_RTP.bin) */
        size_t ph_exact_ok = 0U;
        for (int32_t pid = 11; pid <= 20; ++pid) {
            const RtpCatalogEntry *pent = real_lib.FindById(pid);
            size_t plen = 99U;
            uint32_t psr = 0U;
            bool read_res = real_lib.ReadPcmBounded(pid, pcm_buf.data(), pcm_buf.size(), plen, psr);
            if (pent != nullptr && pent->is_placeholder && pent->byte_size == 0U &&
                pent->duration_ms == 0U && !read_res && plen == 0U) {
                ++ph_exact_ok;
            } else {
                std::fprintf(stderr, "[RTP_FAIL] placeholder id=%d contract violated\n", pid);
            }
        }
        RCHECK(ph_exact_ok == 10U, "ALL 10/10 stock 0-byte placeholders (id=11..20) safely flagged and skipped");

        /* 4. Live Cs40l26EvdevEngine empty-dir retry recovery + GetEffectInfo (mounted & unmounted
         * OHOS scene parity + STYLE_HALD8_COLOR_SHUTTER override) + TSan concurrent query */
        char prof_tmpl[256];
        ::snprintf(prof_tmpl, sizeof(prof_tmpl), "%s/rtp_prof_XXXXXX", base);
        char *prof_dir = ::mkdtemp(prof_tmpl);
        RCHECK(prof_dir != nullptr, "mkdtemp prof_dir for isolated haptics profile");
        std::string prof_path = prof_dir ? (std::string(prof_dir) + "/haptics_profile.conf") : "";
        std::string ov_path = prof_dir ? (std::string(prof_dir) + "/haptics_overlay_none.conf") : "";
        if (!prof_path.empty()) {
            Cs40l26EvdevEngine::SetProfilePathsForTest(prof_path.c_str(), nullptr, 0ULL);
            Cs40l26EvdevEngine::SetControlOverlayPathForTest(ov_path.c_str());
        }

        Cs40l26EvdevEngine::SetRtpDirPathForTest("/nonexistent_early_boot_rtp_dir");
        Cs40l26EvdevEngine eng;
        RCHECK(eng.GetLoadedRtpCount() == 0U, "empty/missing early-boot RTP dir returns 0");

        /* 4a. Unmounted RTP library: GetEffectInfo falls back to presets / domain fallbacks */
        HdfEffectInfoVdi ei {};
        RCHECK(eng.GetEffectInfo("haptic.camera.click", ei) == HDF_SUCCESS &&
               ei.isSupportEffect && ei.duration == 16,
               "unmounted haptic.camera.click falls back to preset duration=16");
        RCHECK(eng.GetEffectInfo("haptic.charging", ei) == HDF_SUCCESS &&
               ei.isSupportEffect && ei.duration == 60,
               "unmounted haptic.charging falls back to preset duration=60");
        RCHECK(eng.GetEffectInfo("haptic.battery.charging", ei) == HDF_SUCCESS &&
               ei.isSupportEffect && ei.duration == 300,
               "unmounted haptic.battery.charging falls back to preset duration=300");
        RCHECK(eng.GetEffectInfo("haptic.fingerprint.fail", ei) == HDF_SUCCESS && !ei.isSupportEffect,
               "unmounted haptic.fingerprint.fail not in preset/fallback -> unsupported");
        RCHECK(eng.GetEffectInfo("haptic.fingerprint.record", ei) == HDF_SUCCESS && !ei.isSupportEffect,
               "unmounted haptic.fingerprint.record not in preset/fallback -> unsupported");
        RCHECK(eng.GetEffectInfo("haptic.nfc.card", ei) == HDF_SUCCESS && !ei.isSupportEffect,
               "unmounted haptic.nfc.card not in preset/fallback -> unsupported");

        /* 4b. Mounted RTP library: ALL 24 curated OHOS scenes report supported + exact RTP duration */
        Cs40l26EvdevEngine::SetRtpDirPathForTest(real_rtp_dir);
        RCHECK(eng.GetLoadedRtpCount() == 195U, "engine reloads cleanly once RTP dir becomes available");
        RCHECK(eng.GetEffectInfo("rtp_0", ei) == HDF_SUCCESS && ei.isSupportEffect && ei.duration >= 8,
               "engine GetEffectInfo(rtp_0) supported");
        RCHECK(eng.GetEffectInfo("haptic.rtp.camera_shutter", ei) == HDF_SUCCESS && ei.isSupportEffect,
               "engine GetEffectInfo(haptic.rtp.camera_shutter) supported");
        RCHECK(eng.GetEffectInfo("rtp_404", ei) == HDF_SUCCESS && ei.isSupportEffect,
               "engine GetEffectInfo(rtp_404) supported");
        RCHECK(eng.GetEffectInfo("rtp_11", ei) == HDF_SUCCESS && !ei.isSupportEffect,
               "engine GetEffectInfo(rtp_11 0-byte placeholder) safely unsupported");
        RCHECK(eng.GetEffectInfo("rtp_9999", ei) == HDF_SUCCESS && !ei.isSupportEffect,
               "engine GetEffectInfo(rtp_9999 missing) safely unsupported");

        static const struct {
            const char *name;
            int32_t rtp_id;
        } kAll24OhosScenes[] = {
            {"haptic.camera.click",                 217},
            {"haptic.camera.shutter",               217},
            {"haptic.charging",                      74},
            {"haptic.charging.wired",                74},
            {"haptic.charging.wireless",             75},
            {"haptic.battery.charging",             211},
            {"haptic.fingerprint.unlock_success",   210},
            {"haptic.fingerprint.success",          210},
            {"haptic.fingerprint.unlock_fail",       76},
            {"haptic.fingerprint.fail",              76},
            {"haptic.fingerprint.record",           168},
            {"haptic.lockscreen.face_unlock_fail",   82},
            {"haptic.lockscreen.unlock_failure",     76},
            {"haptic.lockscreen.lock",              209},
            {"haptic.allscreen.slip_back",          162},
            {"haptic.allscreen.upglide_multitask",   72},
            {"haptic.common.success",               167},
            {"haptic.common.fail_pattern1",         165},
            {"haptic.common.long_press1",           410},
            {"haptic.notice.success",               167},
            {"haptic.notice.fail",                  165},
            {"haptic.notice.warning",               164},
            {"haptic.systemui.screenshot",           85},
            {"haptic.nfc.card",                      96},
        };
        size_t scene_match_cnt = 0U;
        for (const auto &sc : kAll24OhosScenes) {
            const RtpCatalogEntry *ent = real_lib.FindById(sc.rtp_id);
            HdfEffectInfoVdi sei {};
            if (ent != nullptr && !ent->is_placeholder &&
                eng.GetEffectInfo(sc.name, sei) == HDF_SUCCESS &&
                sei.isSupportEffect &&
                sei.duration == static_cast<int32_t>(ent->duration_ms)) {
                ++scene_match_cnt;
            } else {
                std::fprintf(stderr, "[RTP_FAIL] mounted OHOS scene mismatch: %s (id=%d got_sup=%d got_dur=%d)\n",
                             sc.name, sc.rtp_id, sei.isSupportEffect ? 1 : 0, sei.duration);
            }
        }
        RCHECK(scene_match_cnt == 24U,
               "ALL 24/24 kOhosSceneRtpAliases report supported + exact RTP duration when mounted");

        /* 4c. STYLE_HALD8_COLOR_SHUTTER override: shutter scenes skip RTP & fall back to preset/fallback,
         * while non-shutter scenes (e.g. haptic.nfc.card, haptic.charging) still route to RTP. */
        if (!prof_path.empty()) {
            int pfd = ::open(prof_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
            if (pfd >= 0) {
                const char *txt = "style=hald8_color_shutter\n";
                (void)::write(pfd, txt, ::strlen(txt));
                ::close(pfd);
            }
            const RtpCatalogEntry *ent_shutter = real_lib.FindById(217);
            const RtpCatalogEntry *ent_nfc = real_lib.FindById(96);
            RCHECK(ent_shutter != nullptr && ent_shutter->duration_ms != 16U,
                   "RTP 217 duration differs from 16ms preset for distinct Hald8Color override check");
            HdfEffectInfoVdi hald8_color_click {}, hald8_color_shutter {}, hald8_color_nfc {};
            RCHECK(eng.GetEffectInfo("haptic.camera.click", hald8_color_click) == HDF_SUCCESS &&
                   hald8_color_click.isSupportEffect && hald8_color_click.duration == 16,
                   "STYLE_HALD8_COLOR_SHUTTER skips RTP for haptic.camera.click (returns preset 16ms)");
            RCHECK(eng.GetEffectInfo("haptic.camera.shutter", hald8_color_shutter) == HDF_SUCCESS &&
                   hald8_color_shutter.isSupportEffect && hald8_color_shutter.duration == 16,
                   "STYLE_HALD8_COLOR_SHUTTER skips RTP for haptic.camera.shutter (returns fallback 16ms)");
            RCHECK(ent_nfc != nullptr &&
                   eng.GetEffectInfo("haptic.nfc.card", hald8_color_nfc) == HDF_SUCCESS &&
                   hald8_color_nfc.isSupportEffect &&
                   hald8_color_nfc.duration == static_cast<int32_t>(ent_nfc->duration_ms),
                   "STYLE_HALD8_COLOR_SHUTTER preserves RTP routing for non-shutter haptic.nfc.card");

            /* 4d. STYLE_STOCK_XIAOMI_RAM & pwle_enable=0 MUST skip OHOS->RTP PWLE routing
             * (honoring user Bank-0 RAM mode) while explicit rtp_0 stays queryable. */
            const char *kRamOnlyConfs[] = {
                "style=stock_xiaomi_ram\n",
                "style=flagship_pwle\npwle_enable=0\n",
            };
            for (const char *conf_txt : kRamOnlyConfs) {
                int rfd = ::open(prof_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
                if (rfd >= 0) {
                    (void)::write(rfd, conf_txt, ::strlen(conf_txt));
                    ::close(rfd);
                }
                HdfEffectInfoVdi ram_click {}, ram_nfc {}, ram_explicit {};
                RCHECK(eng.GetEffectInfo("haptic.camera.click", ram_click) == HDF_SUCCESS &&
                       ram_click.isSupportEffect && ram_click.duration == 16,
                       "RAM-only / pwle_enable=0 skips OHOS->RTP for haptic.camera.click (16ms preset)");
                RCHECK(eng.GetEffectInfo("haptic.nfc.card", ram_nfc) == HDF_SUCCESS &&
                       !ram_nfc.isSupportEffect,
                       "RAM-only / pwle_enable=0 skips OHOS->RTP for haptic.nfc.card");
                RCHECK(eng.GetEffectInfo("rtp_0", ram_explicit) == HDF_SUCCESS &&
                       ram_explicit.isSupportEffect,
                       "explicit rtp_0 remains queryable under RAM-only / pwle_enable=0");
            }
            (void)::unlink(prof_path.c_str());
        }

        /* Existing OHOS preset stays 100% intact */
        RCHECK(eng.GetEffectInfo("haptic.clock.timer", ei) == HDF_SUCCESS && ei.isSupportEffect,
               "existing OHOS preset haptic.clock.timer unaffected");

        pthread_t th[4];
        RtpTsanArg args[4];
        for (int t = 0; t < 4; ++t) {
            args[t].eng = &eng;
            args[t].tid = t;
            ::pthread_create(&th[t], nullptr, rtp_tsan_worker, &args[t]);
        }
        for (int t = 0; t < 4; ++t) ::pthread_join(th[t], nullptr);
        Cs40l26EvdevEngine::SetRtpDirPathForTest(nullptr);
        Cs40l26EvdevEngine::SetProfilePathsForTest(nullptr, nullptr, 250000000ULL);
        Cs40l26EvdevEngine::SetControlOverlayPathForTest(nullptr);
        if (prof_dir != nullptr) {
            rm_tree(prof_dir);
        }
    }

    int fd1 = count_fds();
    RCHECK(fd1 == fd0, "zero FD leak");
    int p = g_pass.load();
    int f = g_fail.load();
    std::printf("WAVE_H1B_CS40L26_RTP_SUMMARY pass=%d fail=%d fd=%d->%d\n", p, f, fd0, fd1);
    return f == 0 ? 0 : 1;
}
