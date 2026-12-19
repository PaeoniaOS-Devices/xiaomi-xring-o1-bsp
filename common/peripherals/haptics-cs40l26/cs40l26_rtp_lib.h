// SPDX-License-Identifier: Apache-2.0
// cs40l26_rtp_lib.h - Pure OHOS musl loader & hardware-safe PWLE transcoder for
// stock Xiaomi odm:/firmware/*_RTP.bin high-definition haptics library.
//
// Invariants:
//   - F-track base protection untouched: NEVER writes/modifies cs40l26.{wmfw,bin}.
//   - Pure read-only bounded file I/O (O_NOFOLLOW, S_ISREG, max file size cap).
//   - Zero dynamic exceptions/RTTI, zero abort/__emutls/fchmod symbols.
//   - Every transcoded Type-12 WT_TYPE_V6_PWLE packet strictly obeys CS40L26A physical
//     excursion/coil safety clamps: 0x02000C DVL header, <= 64% VBST (lvl12 <= 0x051E),
//     [105..250 Hz] resonant band, <= 3000 ms duration clamp, and mandatory 2-point
//     30 Hz CLAB active-braking tail (>= 4.50 ms), passing ValidateDispatchSafetyGuard().
#ifndef DIJUN_CS40L26_RTP_LIB_H
#define DIJUN_CS40L26_RTP_LIB_H

#include <cstddef>
#include <cstdint>

namespace dijun_vib {

struct RtpCatalogEntry {
    int32_t  effect_id;
    char     filename[96];
    char     name[64];
    uint32_t sample_rate_hz;
    uint32_t byte_size;
    uint32_t duration_ms;
    bool     is_placeholder;
};

class RtpLibrary {
public:
    static constexpr size_t   kMaxCatalogEntries   = 512U;
    static constexpr uint32_t kMaxEffectId         = 10000U;
    static constexpr uint32_t kDefaultSampleRateHz = 24000U;
    static constexpr uint32_t kMaxFileBytes        = 4U * 1024U * 1024U; // 4 MiB catalog safety cap
    static constexpr uint32_t kMaxPcmReadBytes     = 72000U;             // 3.0 s @ 24 kHz
    static constexpr uint32_t kMaxDurationMs       = 3000U;              // hard per-OWT duration cap
    static constexpr uint8_t  kSafeMaxVbstPct      = 64U;                // hard <= 64% VBST
    static constexpr uint16_t kMinFreqHz           = 105U;
    static constexpr uint16_t kMaxFreqHz           = 250U;

    RtpLibrary() noexcept;

    void Clear() noexcept;
    size_t LoadFromDirectory(const char *dir_path) noexcept;
    size_t Count() const noexcept { return count_; }
    size_t NonEmptyCount() const noexcept { return non_empty_count_; }
    const char *LoadedDir() const noexcept { return loaded_dir_; }

    const RtpCatalogEntry *FindById(int32_t effect_id) const noexcept;
    const RtpCatalogEntry *EntryAt(size_t index) const noexcept;

    // Reads up to min(max_bytes, kMaxPcmReadBytes) signed-8-bit PCM bytes safely (O_NOFOLLOW + S_ISREG).
    bool ReadPcmBounded(int32_t effect_id, int8_t *out_pcm, size_t max_bytes,
                        size_t &out_len, uint32_t &out_sample_rate_hz) const noexcept;

    // Parses stock filename: "<id>_<name>[_<kHz>KHz][_<S|P>][_<ver>]_RTP.bin" or "<id>_RTP.bin".
    static bool ParseFilename(const char *filename, int32_t &out_id,
                              char *out_name, size_t name_cap,
                              uint32_t &out_sample_rate_hz) noexcept;

    // Resolves effect_type ("rtp_<id>", "haptic.rtp.<id>", "xiaomi.rtp.<id>",
    // "effect_rtp_<id>", or semantic alias like "haptic.rtp.camera_shutter") to numeric RTP ID.
    static bool ResolveEffectId(const char *effect_type, int32_t &out_id) noexcept;

    // Maps curated HarmonyOS flagship system haptic cues (camera shutter, charging, fingerprint,
    // gestures, alerts, lock) to stock odm:/firmware/*_RTP.bin IDs when the RTP library is mounted.
    // Preserves crisp keyboard PWLE and standard timer/dial presets untouched.
    static bool ResolveOhosSceneId(const char *effect_type, int32_t &out_id) noexcept;

    // Transcodes signed 8-bit PCM waveform into hardware-legal CS40L26 Type-12 WT_TYPE_V6_PWLE
    // with DVL header (0x02000C), <= 64% VBST clamp, [105..250 Hz] freq clamp, <= 3000 ms duration,
    // and mandatory 2-point 30 Hz CLAB active-braking tail (>= 4.50 ms).
    static bool EncodeRtpPcmToSafePwle(const int8_t *pcm, size_t pcm_len,
                                       uint32_t sample_rate_hz,
                                       uint8_t gain_pct,
                                       uint16_t cal_f0_q10_2,
                                       uint8_t max_vbst_pct,
                                       uint32_t max_dur_ms,
                                       uint8_t brake_qms,
                                       int16_t *out_s16, size_t max_s16,
                                       uint32_t &out_s16_len,
                                       uint32_t &out_total_ms) noexcept;

private:
    char            loaded_dir_[256];
    RtpCatalogEntry entries_[kMaxCatalogEntries];
    size_t          count_;
    size_t          non_empty_count_;
};

} // namespace dijun_vib

#endif // DIJUN_CS40L26_RTP_LIB_H
