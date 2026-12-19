// SPDX-License-Identifier: Apache-2.0
// cs40l26_rtp_lib.cpp - Pure OHOS musl CS40L26 stock *_RTP.bin loader & safe PWLE transcoder.
#include "cs40l26_rtp_lib.h"

#include <cctype>
#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace dijun_vib {
namespace {

constexpr uint32_t kPwleHeaderDvlWord    = 0x02000CU; // PWLE_FTR_DVL_BIT | WT_TYPE_V6_PWLE
constexpr uint16_t kClabBrakeFreqQ10_2   = 0x0078U;   // 30.0 Hz CLAB sentinel
constexpr uint32_t kPwleFlagValid        = 0x01U;
constexpr uint32_t kPwleFlagBrake        = 0x05U;     // PWLE_BRAKE_BIT | valid
constexpr uint32_t kPwleFlagChirp        = 0x09U;     // PWLE_CHIRP_BIT | valid
constexpr uint16_t kSafePwleLvl12Max     = 0x051EU;   // 64% of 0x07FF
constexpr uint8_t  kMinBrakeQms          = 18U;       // 4.50 ms CLAB minimum
constexpr uint8_t  kMaxBrakeQms          = 28U;       // 7.00 ms CLAB maximum
constexpr uint16_t kDefaultCalF0Q10_2    = 519U;      // 129.75 Hz

struct RtpAliasEntry {
    const char *alias;
    int32_t     effect_id;
};

// Semantic aliases mapping named HMOS/Xiaomi haptic cues to exact stock odm:/firmware/*_RTP.bin IDs.
constexpr RtpAliasEntry kRtpSemanticAliases[] = {
    {"haptic.rtp.click",                0},
    {"haptic.rtp.double_click",         1},
    {"haptic.rtp.tick",                 2},
    {"haptic.rtp.thud",                 3},
    {"haptic.rtp.pop",                  4},
    {"haptic.rtp.heavy_click",          5},
    {"haptic.rtp.ringtone1",            6},
    {"haptic.rtp.ringtone2",            7},
    {"haptic.rtp.ringtone3",            8},
    {"haptic.rtp.ringtone4",            9},
    {"haptic.rtp.mi",                  40},
    {"haptic.rtp.wind_chime",          46},
    {"haptic.rtp.incoming_message",    64},
    {"haptic.rtp.message_sent",        65},
    {"haptic.rtp.gesture_up_slide",    72},
    {"haptic.rtp.charge_wire",         74},
    {"haptic.rtp.charge_wireless",     75},
    {"haptic.rtp.unlock_failed",       76},
    {"haptic.rtp.faceid_wrong",        82},
    {"haptic.rtp.screenshot",          85},
    {"haptic.rtp.nfc_card",            96},
    {"haptic.rtp.gesture_back_pull",  162},
    {"haptic.rtp.gesture_back_release",163},
    {"haptic.rtp.alert",              164},
    {"haptic.rtp.feedback_negative",  165},
    {"haptic.rtp.feedback_neutral",   166},
    {"haptic.rtp.feedback_positive",  167},
    {"haptic.rtp.fingerprint_record", 168},
    {"haptic.rtp.lockdown",           169},
    {"haptic.rtp.signal_button",      175},
    {"haptic.rtp.signal_clock",       177},
    {"haptic.rtp.signal_key",         180},
    {"haptic.rtp.signal_switch",      187},
    {"haptic.rtp.boundary_bounce",    201},
    {"haptic.rtp.boundary_bottom",    202},
    {"haptic.rtp.boundary_top",       203},
    {"haptic.rtp.slide_tag",          204},
    {"haptic.rtp.super_positive",     205},
    {"haptic.rtp.positive",           206},
    {"haptic.rtp.negative",           207},
    {"haptic.rtp.mute",               208},
    {"haptic.rtp.screen_lock",        209},
    {"haptic.rtp.fingerprint_unlock", 210},
    {"haptic.rtp.charge",             211},
    {"haptic.rtp.camera_shutter",     217},
    {"haptic.rtp.wechat_pat",         301},
    {"haptic.rtp.wechat_bomb",        302},
    {"haptic.rtp.longpress",          410},
    {"haptic.rtp.acoustic_guitar",    521},
};

// Curated HarmonyOS native system cues mapped to verified stock odm:/firmware/*_RTP.bin IDs.
// Active only when the stock RTP library is mounted; falls back transparently to presets otherwise.
static constexpr RtpAliasEntry kOhosSceneRtpAliases[] = {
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

inline void WriteUnpacked24Word(uint8_t *dst, uint32_t word24) noexcept
{
    dst[0] = 0x00U;
    dst[1] = static_cast<uint8_t>((word24 >> 16) & 0xFFU);
    dst[2] = static_cast<uint8_t>((word24 >> 8) & 0xFFU);
    dst[3] = static_cast<uint8_t>(word24 & 0xFFU);
}

inline uint16_t PctToLvl12Clamped(uint32_t pct, uint8_t max_vbst_pct) noexcept
{
    uint32_t cap_pct = (max_vbst_pct > RtpLibrary::kSafeMaxVbstPct)
                           ? RtpLibrary::kSafeMaxVbstPct
                           : max_vbst_pct;
    if (pct > cap_pct) {
        pct = cap_pct;
    }
    uint32_t lvl = (pct * 0x07FFU + 50U) / 100U;
    if (lvl > kSafePwleLvl12Max) {
        lvl = kSafePwleLvl12Max;
    }
    return static_cast<uint16_t>(lvl);
}

bool ParseStrictNonNegInt(const char *s, int32_t max_val, int32_t &out_val) noexcept
{
    if (s == nullptr || s[0] == '\0') {
        return false;
    }
    uint64_t acc = 0ULL;
    size_t digits = 0U;
    for (const char *p = s; *p != '\0'; ++p) {
        if (*p < '0' || *p > '9') {
            return false;
        }
        acc = acc * 10ULL + static_cast<uint64_t>(*p - '0');
        ++digits;
        if (digits > 6U || acc > static_cast<uint64_t>(max_val)) {
            return false;
        }
    }
    out_val = static_cast<int32_t>(acc);
    return true;
}

bool IsSafeLeafName(const char *name) noexcept
{
    if (name == nullptr || name[0] == '\0' || name[0] == '.') {
        return false;
    }
    for (const char *p = name; *p != '\0'; ++p) {
        if (*p == '/' || *p == '\\') {
            return false;
        }
    }
    if (::strstr(name, "..") != nullptr) {
        return false;
    }
    return true;
}

} // namespace

RtpLibrary::RtpLibrary() noexcept
    : loaded_dir_{0},
      entries_{},
      count_(0U),
      non_empty_count_(0U)
{
}

void RtpLibrary::Clear() noexcept
{
    loaded_dir_[0] = '\0';
    count_ = 0U;
    non_empty_count_ = 0U;
}

bool RtpLibrary::ParseFilename(const char *filename, int32_t &out_id,
                               char *out_name, size_t name_cap,
                               uint32_t &out_sample_rate_hz) noexcept
{
    if (!IsSafeLeafName(filename)) {
        return false;
    }
    const size_t flen = ::strlen(filename);
    static constexpr char kSuffix[] = "_RTP.bin";
    static constexpr size_t kSuffixLen = sizeof(kSuffix) - 1U;
    if (flen <= kSuffixLen || flen >= 96U) {
        return false;
    }
    if (::memcmp(filename + flen - kSuffixLen, kSuffix, kSuffixLen) != 0) {
        return false;
    }

    // Parse leading digits for effect_id
    size_t dlen = 0U;
    while (dlen < flen - kSuffixLen && filename[dlen] >= '0' && filename[dlen] <= '9') {
        ++dlen;
    }
    if (dlen == 0U || dlen > 5U) {
        return false;
    }
    char id_buf[8] = {0};
    ::memcpy(id_buf, filename, dlen);
    int32_t parsed_id = -1;
    if (!ParseStrictNonNegInt(id_buf, static_cast<int32_t>(kMaxEffectId), parsed_id)) {
        return false;
    }

    uint32_t sr_hz = kDefaultSampleRateHz;
    char parsed_name[64] = {0};

    const size_t stem_end = flen - kSuffixLen;
    if (dlen == stem_end) {
        // Bare pattern: e.g. "404_RTP.bin"
        ::snprintf(parsed_name, sizeof(parsed_name), "rtp_%d", parsed_id);
    } else {
        if (filename[dlen] != '_') {
            return false;
        }
        size_t nstart = dlen + 1U;
        size_t nend = stem_end;
        // Strip optional trailing "_<digits>.<digits>" version tag (matching stock vibratorfeature regex)
        if (nend > nstart + 3U) {
            size_t vp = nend;
            bool saw_dot = false;
            size_t digits_after = 0U;
            size_t digits_before = 0U;
            while (vp > nstart && filename[vp - 1U] >= '0' && filename[vp - 1U] <= '9') {
                --vp;
                ++digits_after;
            }
            if (vp > nstart && filename[vp - 1U] == '.') {
                saw_dot = true;
                --vp;
                while (vp > nstart && filename[vp - 1U] >= '0' && filename[vp - 1U] <= '9') {
                    --vp;
                    ++digits_before;
                }
            }
            if (saw_dot && digits_before > 0U && digits_after > 0U &&
                vp > nstart && filename[vp - 1U] == '_') {
                nend = vp - 1U;
            }
        }
        // Strip optional trailing "_P" or "_S" channel/priority tag
        if (nend > nstart + 2U && filename[nend - 2U] == '_' &&
            (filename[nend - 1U] == 'P' || filename[nend - 1U] == 'S')) {
            nend -= 2U;
        }
        // Check optional trailing "_<N>KHz" sample-rate tag
        if (nend > nstart + 4U && ::memcmp(filename + nend - 3U, "KHz", 3U) == 0) {
            size_t khz_pos = nend - 3U;
            while (khz_pos > nstart && filename[khz_pos - 1U] >= '0' && filename[khz_pos - 1U] <= '9') {
                --khz_pos;
            }
            if (khz_pos > nstart && filename[khz_pos - 1U] == '_') {
                char kbuf[8] = {0};
                size_t klen = (nend - 3U) - khz_pos;
                if (klen > 0U && klen < sizeof(kbuf)) {
                    ::memcpy(kbuf, filename + khz_pos, klen);
                    int32_t khz = 0;
                    if (ParseStrictNonNegInt(kbuf, 96, khz) && (khz == 12 || khz == 24 || khz == 48)) {
                        sr_hz = static_cast<uint32_t>(khz) * 1000U;
                        nend = khz_pos - 1U;
                    }
                }
            }
        }
        size_t copy_len = (nend > nstart) ? (nend - nstart) : 0U;
        if (copy_len == 0U) {
            ::snprintf(parsed_name, sizeof(parsed_name), "rtp_%d", parsed_id);
        } else {
            if (copy_len >= sizeof(parsed_name)) {
                copy_len = sizeof(parsed_name) - 1U;
            }
            ::memcpy(parsed_name, filename + nstart, copy_len);
            parsed_name[copy_len] = '\0';
        }
    }

    out_id = parsed_id;
    out_sample_rate_hz = sr_hz;
    if (out_name != nullptr && name_cap > 0U) {
        ::snprintf(out_name, name_cap, "%s", parsed_name);
    }
    return true;
}

bool RtpLibrary::ResolveEffectId(const char *effect_type, int32_t &out_id) noexcept
{
    if (effect_type == nullptr || effect_type[0] == '\0') {
        return false;
    }
    const char *num_str = nullptr;
    if (::strncmp(effect_type, "rtp_", 4U) == 0) {
        num_str = effect_type + 4U;
    } else if (::strncmp(effect_type, "haptic.rtp.", 11U) == 0 &&
               effect_type[11] >= '0' && effect_type[11] <= '9') {
        num_str = effect_type + 11U;
    } else if (::strncmp(effect_type, "xiaomi.rtp.", 11U) == 0) {
        num_str = effect_type + 11U;
    } else if (::strncmp(effect_type, "effect_rtp_", 11U) == 0) {
        num_str = effect_type + 11U;
    }
    if (num_str != nullptr) {
        return ParseStrictNonNegInt(num_str, static_cast<int32_t>(kMaxEffectId), out_id);
    }
    for (size_t i = 0U; i < sizeof(kRtpSemanticAliases) / sizeof(kRtpSemanticAliases[0]); ++i) {
        if (::strcmp(effect_type, kRtpSemanticAliases[i].alias) == 0) {
            out_id = kRtpSemanticAliases[i].effect_id;
            return true;
        }
    }
    return false;
}

bool RtpLibrary::ResolveOhosSceneId(const char *effect_type, int32_t &out_id) noexcept
{
    if (effect_type == nullptr || effect_type[0] == '\0') {
        return false;
    }
    for (size_t i = 0U; i < sizeof(kOhosSceneRtpAliases) / sizeof(kOhosSceneRtpAliases[0]); ++i) {
        if (::strcmp(effect_type, kOhosSceneRtpAliases[i].alias) == 0) {
            out_id = kOhosSceneRtpAliases[i].effect_id;
            return true;
        }
    }
    return false;
}

size_t RtpLibrary::LoadFromDirectory(const char *dir_path) noexcept
{
    Clear();
    if (dir_path == nullptr || dir_path[0] == '\0') {
        return 0U;
    }
    int dfd = ::open(dir_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0) {
        return 0U;
    }
    DIR *dir = ::fdopendir(dfd);
    if (dir == nullptr) {
        ::close(dfd);
        return 0U;
    }

    ::snprintf(loaded_dir_, sizeof(loaded_dir_), "%s", dir_path);

    struct dirent *de = nullptr;
    while ((de = ::readdir(dir)) != nullptr) {
        if (count_ >= kMaxCatalogEntries) {
            break;
        }
        int32_t eid = -1;
        char ename[64] = {0};
        uint32_t sr_hz = kDefaultSampleRateHz;
        if (!ParseFilename(de->d_name, eid, ename, sizeof(ename), sr_hz)) {
            continue;
        }

        // Strict O_NOFOLLOW + regular-file verification (rejects symlinks/FIFOs/devices)
        int ffd = ::openat(dfd, de->d_name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (ffd < 0) {
            continue;
        }
        struct stat st {};
        bool reg_ok = (::fstat(ffd, &st) == 0 && S_ISREG(st.st_mode) &&
                       st.st_size >= 0 && static_cast<uint64_t>(st.st_size) <= kMaxFileBytes);
        ::close(ffd);
        if (!reg_ok) {
            continue;
        }

        // Reject duplicate numeric IDs (first valid entry wins deterministically after sort)
        bool dup = false;
        for (size_t i = 0U; i < count_; ++i) {
            if (entries_[i].effect_id == eid) {
                dup = true;
                break;
            }
        }
        if (dup) {
            continue;
        }

        RtpCatalogEntry &ent = entries_[count_++];
        ent.effect_id = eid;
        ::snprintf(ent.filename, sizeof(ent.filename), "%s", de->d_name);
        ::snprintf(ent.name, sizeof(ent.name), "%s", ename);
        ent.sample_rate_hz = sr_hz;
        ent.byte_size = static_cast<uint32_t>(st.st_size);
        ent.is_placeholder = (ent.byte_size == 0U);
        if (ent.is_placeholder) {
            ent.duration_ms = 0U;
        } else {
            uint64_t raw_ms = (static_cast<uint64_t>(ent.byte_size) * 1000ULL + (sr_hz / 2U)) / sr_hz;
            if (raw_ms < 8ULL) raw_ms = 8ULL;
            if (raw_ms > kMaxDurationMs) raw_ms = kMaxDurationMs;
            ent.duration_ms = static_cast<uint32_t>(raw_ms);
            ++non_empty_count_;
        }
    }
    ::closedir(dir);

    // Deterministic insertion sort by effect_id (enables O(log N) binary lookup)
    for (size_t i = 1U; i < count_; ++i) {
        RtpCatalogEntry key = entries_[i];
        size_t j = i;
        while (j > 0U && entries_[j - 1U].effect_id > key.effect_id) {
            entries_[j] = entries_[j - 1U];
            --j;
        }
        entries_[j] = key;
    }

    return count_;
}

const RtpCatalogEntry *RtpLibrary::FindById(int32_t effect_id) const noexcept
{
    if (effect_id < 0 || count_ == 0U) {
        return nullptr;
    }
    size_t lo = 0U;
    size_t hi = count_;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2U;
        if (entries_[mid].effect_id < effect_id) {
            lo = mid + 1U;
        } else {
            hi = mid;
        }
    }
    if (lo < count_ && entries_[lo].effect_id == effect_id) {
        return &entries_[lo];
    }
    return nullptr;
}

const RtpCatalogEntry *RtpLibrary::EntryAt(size_t index) const noexcept
{
    return (index < count_) ? &entries_[index] : nullptr;
}

bool RtpLibrary::ReadPcmBounded(int32_t effect_id, int8_t *out_pcm, size_t max_bytes,
                                size_t &out_len, uint32_t &out_sample_rate_hz) const noexcept
{
    out_len = 0U;
    out_sample_rate_hz = kDefaultSampleRateHz;
    if (out_pcm == nullptr || max_bytes == 0U || loaded_dir_[0] == '\0') {
        return false;
    }
    const RtpCatalogEntry *ent = FindById(effect_id);
    if (ent == nullptr || ent->is_placeholder || !IsSafeLeafName(ent->filename)) {
        return false;
    }

    int dfd = ::open(loaded_dir_, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0) {
        return false;
    }
    int fd = ::openat(dfd, ent->filename, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    ::close(dfd);
    if (fd < 0) {
        return false;
    }
    struct stat st {};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size <= 0 || static_cast<uint64_t>(st.st_size) > kMaxFileBytes) {
        ::close(fd);
        return false;
    }

    size_t cap = max_bytes;
    if (cap > kMaxPcmReadBytes) {
        cap = kMaxPcmReadBytes;
    }
    size_t target = static_cast<size_t>(st.st_size);
    if (target > cap) {
        target = cap;
    }

    size_t got = 0U;
    while (got < target) {
        ssize_t n = ::read(fd, out_pcm + got, target - got);
        if (n > 0) {
            got += static_cast<size_t>(n);
        } else if (n == 0) {
            break;
        } else if (errno == EINTR) {
            continue;
        } else {
            ::close(fd);
            return false;
        }
    }
    ::close(fd);
    if (got == 0U) {
        return false;
    }
    out_len = got;
    out_sample_rate_hz = ent->sample_rate_hz;
    return true;
}

bool RtpLibrary::EncodeRtpPcmToSafePwle(const int8_t *pcm, size_t pcm_len,
                                        uint32_t sample_rate_hz,
                                        uint8_t gain_pct,
                                        uint16_t cal_f0_q10_2,
                                        uint8_t max_vbst_pct,
                                        uint32_t max_dur_ms,
                                        uint8_t brake_qms,
                                        int16_t *out_s16, size_t max_s16,
                                        uint32_t &out_s16_len,
                                        uint32_t &out_total_ms) noexcept
{
    out_s16_len = 0U;
    out_total_ms = 0U;
    if (pcm == nullptr || pcm_len == 0U || out_s16 == nullptr || max_s16 < 72U) {
        return false;
    }
    if (sample_rate_hz < 8000U || sample_rate_hz > 96000U) {
        sample_rate_hz = kDefaultSampleRateHz;
    }
    uint8_t safe_vbst_cap = (max_vbst_pct == 0U || max_vbst_pct > kSafeMaxVbstPct)
                                ? kSafeMaxVbstPct
                                : max_vbst_pct;
    uint32_t safe_dur_cap = (max_dur_ms == 0U || max_dur_ms > kMaxDurationMs)
                                ? kMaxDurationMs
                                : max_dur_ms;
    uint8_t eff_gain = (gain_pct > 100U) ? 100U : gain_pct;
    if (eff_gain == 0U) {
        return false;
    }
    uint8_t eff_brake_qms = brake_qms;
    if (eff_brake_qms < kMinBrakeQms) eff_brake_qms = kMinBrakeQms;
    if (eff_brake_qms > kMaxBrakeQms) eff_brake_qms = kMaxBrakeQms;

    uint16_t safe_f0_q = cal_f0_q10_2;
    if (safe_f0_q < static_cast<uint16_t>(kMinFreqHz * 4U) ||
        safe_f0_q > static_cast<uint16_t>(kMaxFreqHz * 4U)) {
        safe_f0_q = kDefaultCalF0Q10_2;
    }

    // Limit PCM span strictly to safe_dur_cap ms
    const size_t max_samples = (static_cast<uint64_t>(safe_dur_cap) * sample_rate_hz) / 1000ULL;
    const size_t use_len = (pcm_len > max_samples && max_samples > 0U) ? max_samples : pcm_len;

    uint32_t raw_dur_ms = static_cast<uint32_t>(
        (static_cast<uint64_t>(use_len) * 1000ULL + (sample_rate_hz / 2U)) / sample_rate_hz);
    if (raw_dur_ms < 4U) raw_dur_ms = 4U;
    if (raw_dur_ms > safe_dur_cap) raw_dur_ms = safe_dur_cap;

    // Choose 5..12 active envelope windows so total segments (1 onset + active + 2 CLAB) is 8..15
    // (always in [6..15], never tripping the 5-segment transient <=3.5ms rule while obeying ALL
    // DVL + <=64% VBST + 2-point 30Hz CLAB hardware safety invariants in ValidateDispatchSafetyGuard!).
    size_t n_windows = 6U;
    if (raw_dur_ms >= 200U) n_windows = 12U;
    else if (raw_dur_ms >= 80U) n_windows = 10U;
    else if (raw_dur_ms >= 30U) n_windows = 8U;
    if (n_windows > use_len) {
        n_windows = (use_len >= 4U) ? use_len : 4U;
    }
    if (n_windows > 12U) n_windows = 12U;

    struct PwleSeg {
        uint32_t qms;
        uint16_t lvl12;
        uint16_t fq;
        uint32_t flags4;
    };
    PwleSeg segs[15] = {};
    size_t seg_count = 0U;
    uint32_t total_qms = 0U;

    const uint32_t max_total_qms = safe_dur_cap * 4U;
    const uint32_t max_active_qms =
        (max_total_qms > eff_brake_qms + static_cast<uint32_t>(n_windows))
            ? (max_total_qms - eff_brake_qms)
            : static_cast<uint32_t>(n_windows);
    uint32_t active_total_qms = raw_dur_ms * 4U;
    if (active_total_qms > max_active_qms) {
        active_total_qms = max_active_qms;
    }
    if (active_total_qms < static_cast<uint32_t>(n_windows)) {
        active_total_qms = static_cast<uint32_t>(n_windows);
    }

    uint16_t prev_fq = safe_f0_q;
    for (size_t w = 0U; w < n_windows; ++w) {
        size_t s0 = (w * use_len) / n_windows;
        size_t s1 = ((w + 1U) * use_len) / n_windows;
        if (s1 <= s0) s1 = (s0 < use_len) ? (s0 + 1U) : use_len;

        uint32_t peak_abs = 0U;
        uint32_t zc = 0U;
        int8_t last_nz_sign = 0;
        for (size_t k = s0; k < s1 && k < use_len; ++k) {
            int32_t v = static_cast<int32_t>(pcm[k]);
            uint32_t a = static_cast<uint32_t>(v < 0 ? -v : v);
            if (a > peak_abs) peak_abs = a;
            if (v != 0) {
                int8_t cur_sign = (v > 0) ? 1 : -1;
                if (last_nz_sign != 0 && cur_sign != last_nz_sign) {
                    ++zc;
                }
                last_nz_sign = cur_sign;
            }
        }

        // Convert 8-bit peak [0..128] -> scaled VBST % strictly <= safe_vbst_cap (<= 64%)
        uint32_t raw_pct = (peak_abs * static_cast<uint32_t>(safe_vbst_cap) + 64U) / 128U;
        uint32_t scaled_pct = (raw_pct * static_cast<uint32_t>(eff_gain) + 50U) / 100U;
        uint16_t lvl12 = PctToLvl12Clamped(scaled_pct, safe_vbst_cap);

        // Estimate instantaneous window frequency clamped strictly to [105..250 Hz] (Q10.2)
        uint16_t fq = safe_f0_q;
        size_t w_samples = s1 - s0;
        if (zc >= 2U && w_samples >= 32U) {
            uint64_t fq_calc = (static_cast<uint64_t>(zc) * 2ULL * sample_rate_hz) / w_samples; // Q10.2 = 4 * Hz
            if (fq_calc < static_cast<uint64_t>(kMinFreqHz * 4U)) fq_calc = kMinFreqHz * 4U;
            if (fq_calc > static_cast<uint64_t>(kMaxFreqHz * 4U)) fq_calc = kMaxFreqHz * 4U;
            fq = static_cast<uint16_t>(fq_calc);
        }

        if (w == 0U) {
            // Segment 0: zero-time onset anchor
            segs[seg_count++] = {0U, lvl12, fq, kPwleFlagValid};
            prev_fq = fq;
        }
        uint32_t win_qms = active_total_qms / static_cast<uint32_t>(n_windows);
        if (w + 1U == n_windows) {
            uint32_t used_qms = win_qms * static_cast<uint32_t>(n_windows - 1U);
            win_qms = (active_total_qms > used_qms) ? (active_total_qms - used_qms) : 1U;
        }
        if (win_qms == 0U) win_qms = 1U;
        if (win_qms > 0xFFFFU) win_qms = 0xFFFFU;
        uint32_t flg = (fq != prev_fq) ? kPwleFlagChirp : kPwleFlagValid;
        segs[seg_count++] = {win_qms, lvl12, fq, flg};
        total_qms += win_qms;
        prev_fq = fq;
    }

    // Mandatory 2-point 30 Hz CLAB active-braking tail (>= 4.50 ms)
    segs[seg_count++] = {0U, 0U, kClabBrakeFreqQ10_2, kPwleFlagBrake};
    segs[seg_count++] = {eff_brake_qms, 0U, kClabBrakeFreqQ10_2, kPwleFlagBrake};
    total_qms += eff_brake_qms;

    if (seg_count < 6U || seg_count > 15U) {
        return false;
    }

    const uint32_t payload_words = static_cast<uint32_t>(2U + seg_count * 2U + 1U);
    const size_t total_bytes = 12U + static_cast<size_t>(payload_words) * 4U;
    const uint32_t s16_len = static_cast<uint32_t>(total_bytes / 2U);
    if (s16_len > max_s16 || total_bytes > 160U) {
        return false;
    }

    uint8_t raw_bytes[160] = {0};
    const uint32_t wlen_samples = (total_qms * 2U) & 0x3FFFFFU;

    WriteUnpacked24Word(&raw_bytes[0], kPwleHeaderDvlWord);
    WriteUnpacked24Word(&raw_bytes[4], 0x000003U);
    WriteUnpacked24Word(&raw_bytes[8], payload_words);
    WriteUnpacked24Word(&raw_bytes[12], 0x800000U | wlen_samples);
    WriteUnpacked24Word(&raw_bytes[16], 0x000000U);

    for (size_t i = 0U; i < seg_count; ++i) {
        uint32_t qms = segs[i].qms > 0xFFFFU ? 0xFFFFU : segs[i].qms;
        uint32_t hdr4 = (i == 0U) ? static_cast<uint32_t>(seg_count & 0x0FU) : 0U;
        uint32_t seg_hi = ((hdr4 & 0x0FU) << 20) | ((qms & 0xFFFFU) << 4) | ((segs[i].lvl12 >> 8) & 0x0FU);
        uint32_t seg_lo = ((segs[i].lvl12 & 0xFFU) << 16) |
                          ((static_cast<uint32_t>(segs[i].fq) & 0x0FFFU) << 4) |
                          (segs[i].flags4 & 0x0FU);
        size_t off = 12U + (2U + i * 2U) * 4U;
        WriteUnpacked24Word(&raw_bytes[off], seg_hi);
        WriteUnpacked24Word(&raw_bytes[off + 4U], seg_lo);
    }
    WriteUnpacked24Word(&raw_bytes[12U + (2U + seg_count * 2U) * 4U], 0x000000U);

    ::memcpy(out_s16, raw_bytes, total_bytes);
    out_s16_len = s16_len;
    uint32_t ms = (total_qms + 3U) / 4U;
    out_total_ms = (ms < 8U) ? 8U : ms;
    return true;
}

} // namespace dijun_vib
