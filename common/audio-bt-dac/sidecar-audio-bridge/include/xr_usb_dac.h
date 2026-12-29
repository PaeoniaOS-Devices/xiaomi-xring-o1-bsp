/* SPDX-License-Identifier: Apache-2.0
 * xr_usb_dac.h - External USB DAC (snd-usb-audio) Bit-Perfect Hardware Sample-Rate Passthrough.
 * Probes /proc/asound/cardN/{usbid,stream0}, selects exact native rate (44.1kHz..768kHz) &
 * bit depth (S16_LE / S24_3LE / S24_LE / S32_LE / DoP DSD64/128/256 / native DSD_U32_BE),
 * bypasses 48kHz resampling and all speaker/SpatialDap DSP, and configures Linux ALSA hw_params.
 */
#ifndef XR_USB_DAC_H
#define XR_USB_DAC_H

#include "dijun_sidecar_protocol.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Linux kernel <uapi/sound/asound.h> SNDRV_PCM_FORMAT_* verified from linux-6.18-gki-ref */
#define DIJUN_ALSA_FMT_S16_LE      2u
#define DIJUN_ALSA_FMT_S24_LE      6u
#define DIJUN_ALSA_FMT_S32_LE      10u
#define DIJUN_ALSA_FMT_S24_3LE     32u
#define DIJUN_ALSA_FMT_DSD_U16_LE  49u
#define DIJUN_ALSA_FMT_DSD_U32_BE  52u

/* tinyalsav2 pcm_format values matching Android AOSP tinyalsa */
#define TINYALSA_PCM_FORMAT_S16_LE   0u
#define TINYALSA_PCM_FORMAT_S32_LE   1u
#define TINYALSA_PCM_FORMAT_S8       2u
#define TINYALSA_PCM_FORMAT_S24_LE   3u
#define TINYALSA_PCM_FORMAT_S24_3LE  4u

/* Bitmask of supported USB DAC hardware sample rates */
#define DIJUN_DAC_RATE_44100   (1u << 0)
#define DIJUN_DAC_RATE_48000   (1u << 1)
#define DIJUN_DAC_RATE_88200   (1u << 2)
#define DIJUN_DAC_RATE_96000   (1u << 3)
#define DIJUN_DAC_RATE_176400  (1u << 4)
#define DIJUN_DAC_RATE_192000  (1u << 5)
#define DIJUN_DAC_RATE_352800  (1u << 6)
#define DIJUN_DAC_RATE_384000  (1u << 7)
#define DIJUN_DAC_RATE_705600  (1u << 8)
#define DIJUN_DAC_RATE_768000  (1u << 9)

/* Bitmask of supported USB DAC hardware formats */
#define DIJUN_DAC_FMT_S16_LE     (1u << 0)
#define DIJUN_DAC_FMT_S24_3LE    (1u << 1)
#define DIJUN_DAC_FMT_S24_LE     (1u << 2)
#define DIJUN_DAC_FMT_S32_LE     (1u << 3)
#define DIJUN_DAC_FMT_DSD_U32_BE (1u << 4)
#define DIJUN_DAC_FMT_DOP_DSD    (1u << 5)

struct xr_usb_dac_caps {
    bool     connected;
    int32_t  card_idx;
    uint32_t supported_rate_mask;
    uint32_t supported_fmt_mask;
    uint32_t max_rate_hz;
    uint32_t max_channels;
    bool     has_capture;
    char     card_name[48];
    char     usb_id[16];
};

struct xr_usb_dac_hw_plan {
    int32_t  card_idx;
    uint32_t rate_hz;
    uint32_t channels;
    uint32_t bit_width;
    uint32_t bytes_per_frame;
    uint32_t alsa_fmt;       /* DIJUN_ALSA_FMT_* */
    uint32_t tinyalsa_fmt;   /* TINYALSA_PCM_FORMAT_* */
    uint32_t dop_dsd_rate;   /* 0=PCM, 64=DSD64 DoP/Native, 128=DSD128 DoP/Native, 256=DSD256 DoP/Native, 512=Native DSD512 */
    bool     bit_perfect;
};

bool xr_usb_dac_rate_valid(uint32_t rate_hz);
uint32_t xr_usb_dac_rate_to_mask(uint32_t rate_hz);

/* Probe external USB Audio DAC capabilities under sysroot (NULL or "/" for device root) */
int xr_usb_dac_probe_caps(const char *sysroot, struct xr_usb_dac_caps *out_caps);

/* Select Bit-Perfect hardware ALSA parameters matching track native rate & depth */
int xr_usb_dac_plan_hw_params(const struct xr_usb_dac_caps *caps,
                              uint32_t req_rate_hz,
                              uint32_t req_channels,
                              uint32_t req_bit_width,
                              bool want_bit_perfect,
                              bool want_dop_dsd,
                              struct xr_usb_dac_hw_plan *out_plan);

/* Explicit Native DSD_U32_BE hardware planner (32 DSD bits per 32-bit frame):
 * 88200Hz=DSD64, 176400Hz=DSD128, 352800Hz=DSD256, 705600Hz=DSD512.
 * Fail-closed: returns -ENOTSUP unless DAC stream0 explicitly advertises both
 * DIJUN_DAC_FMT_DSD_U32_BE and the requested frame rate. Never used for PCM. */
int xr_usb_dac_plan_native_dsd_hw_params(const struct xr_usb_dac_caps *caps,
                                         uint32_t req_rate_hz,
                                         uint32_t req_channels,
                                         uint32_t req_bit_width,
                                         struct xr_usb_dac_hw_plan *out_plan);

/* Detect standard DoP (DSD over PCM) alternating 0x05 / 0xFA marker bytes in 24/32-bit stereo PCM.
 * sample_fmt MUST be DIJUN_ALSA_FMT_S24_3LE (6B/frame, msb=2), DIJUN_ALSA_FMT_S24_LE (8B/frame, msb=2),
 * or DIJUN_ALSA_FMT_S32_LE (8B/frame, msb=3) to prevent 6B/8B stride misalignment. */
uint32_t xr_usb_dac_detect_dop_marker_fmt(const uint8_t *pcm_bytes,
                                          size_t byte_len,
                                          uint32_t sample_rate_hz,
                                          uint32_t bit_width,
                                          uint32_t channels,
                                          uint32_t sample_fmt);

/* Backward-compatible wrapper (assumes packed S24_3LE for 24-bit and left-aligned S32_LE for 32-bit). */
uint32_t xr_usb_dac_detect_dop_marker(const uint8_t *pcm_bytes,
                                      size_t byte_len,
                                      uint32_t sample_rate_hz,
                                      uint32_t bit_width,
                                      uint32_t channels);

/* UB-free conversion from left-aligned S32_LE to ALSA right-aligned sign-extended S24_LE (>> 8). */
void xr_usb_dac_pack_s32_to_s24_le(const uint8_t *src_s32, uint8_t *dst_s24, size_t n_samples);

/* Direct Linux ALSA /dev/snd/pcmC<card>D0p open + SNDRV_PCM_IOCTL_HW_PARAMS configuration
 * (used when libtinyalsav2 is unavailable or when requesting native DSD_U32_BE / 384kHz direct) */
int xr_usb_dac_alsa_open_hw(const char *sysroot,
                            const struct xr_usb_dac_hw_plan *plan,
                            int *out_fd);

#ifdef __cplusplus
}
#endif

#endif /* XR_USB_DAC_H */
