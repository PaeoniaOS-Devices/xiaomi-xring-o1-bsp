/* SPDX-License-Identifier: Apache-2.0
 * xr_usb_dac.c - External USB DAC (snd-usb-audio) Bit-Perfect Hardware Sample-Rate Passthrough.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "xr_usb_dac.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#ifdef __linux__
#include <sound/asound.h>
#endif

static int dac_join_root(char *out, size_t cap, const char *sysroot, const char *rel)
{
    if (!out || cap == 0u || !rel) return -EINVAL;
    if (!sysroot || !sysroot[0] || strcmp(sysroot, "/") == 0) {
        int n = snprintf(out, cap, "%s", rel);
        return (n > 0 && (size_t)n < cap) ? 0 : -ENAMETOOLONG;
    }
    size_t slen = strlen(sysroot);
    while (slen > 1u && sysroot[slen - 1u] == '/') slen--;
    int n = snprintf(out, cap, "%.*s%s", (int)slen, sysroot, rel);
    return (n > 0 && (size_t)n < cap) ? 0 : -ENAMETOOLONG;
}

static int dac_read_file(const char *path, char *buf, size_t cap)
{
    if (!path || !buf || cap < 2u) return -EINVAL;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    ssize_t n = read(fd, buf, cap - 1u);
    int e = errno;
    close(fd);
    if (n < 0) return -e;
    buf[n] = '\0';
    return 0;
}

bool xr_usb_dac_rate_valid(uint32_t rate_hz)
{
    switch (rate_hz) {
    case 44100u:
    case 48000u:
    case 88200u:
    case 96000u:
    case 176400u:
    case 192000u:
    case 352800u:
    case 384000u:
    case 705600u:
    case 768000u:
        return true;
    default:
        return false;
    }
}

uint32_t xr_usb_dac_rate_to_mask(uint32_t rate_hz)
{
    switch (rate_hz) {
    case 44100u:  return DIJUN_DAC_RATE_44100;
    case 48000u:  return DIJUN_DAC_RATE_48000;
    case 88200u:  return DIJUN_DAC_RATE_88200;
    case 96000u:  return DIJUN_DAC_RATE_96000;
    case 176400u: return DIJUN_DAC_RATE_176400;
    case 192000u: return DIJUN_DAC_RATE_192000;
    case 352800u: return DIJUN_DAC_RATE_352800;
    case 384000u: return DIJUN_DAC_RATE_384000;
    case 705600u: return DIJUN_DAC_RATE_705600;
    case 768000u: return DIJUN_DAC_RATE_768000;
    default:      return 0u;
    }
}

static void parse_stream0_caps(const char *txt, struct xr_usb_dac_caps *caps)
{
    if (!txt || !caps) return;
    bool in_playback = false;
    const char *p = txt;

    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        char line[256];
        if (len >= sizeof(line)) len = sizeof(line) - 1u;
        memcpy(line, p, len);
        line[len] = '\0';

        if (strncmp(line, "Playback:", 9) == 0) {
            in_playback = true;
        } else if (strncmp(line, "Capture:", 8) == 0) {
            in_playback = false;
            caps->has_capture = true;
        } else if (in_playback) {
            if (strstr(line, "Format: S16_LE") != NULL) {
                caps->supported_fmt_mask |= DIJUN_DAC_FMT_S16_LE;
            }
            if (strstr(line, "Format: S24_3LE") != NULL) {
                caps->supported_fmt_mask |= DIJUN_DAC_FMT_S24_3LE;
            }
            if (strstr(line, "Format: S24_LE") != NULL) {
                caps->supported_fmt_mask |= DIJUN_DAC_FMT_S24_LE;
            }
            if (strstr(line, "Format: S32_LE") != NULL) {
                caps->supported_fmt_mask |= DIJUN_DAC_FMT_S32_LE;
            }
            if (strstr(line, "Format: SPECIAL") != NULL || strstr(line, "DSD_U32_BE") != NULL) {
                caps->supported_fmt_mask |= DIJUN_DAC_FMT_DSD_U32_BE;
            }
            const char *ch_p = strstr(line, "Channels:");
            if (ch_p) {
                unsigned long ch = strtoul(ch_p + 9, NULL, 10);
                if (ch > caps->max_channels && ch <= 8ul) {
                    caps->max_channels = (uint32_t)ch;
                }
            }
            const char *rt_p = strstr(line, "Rates:");
            if (rt_p) {
                rt_p += 6;
                /* Handle either discrete list "44100, 48000, 96000, 192000" or continuous "44100 - 384000" */
                const char *dash = strchr(rt_p, '-');
                if (dash && strstr(rt_p, "continuous") != NULL) {
                    unsigned long lo = strtoul(rt_p, NULL, 10);
                    unsigned long hi = strtoul(dash + 1, NULL, 10);
                    static const uint32_t k_rates[10] = {
                        44100u, 48000u, 88200u, 96000u, 176400u, 192000u,
                        352800u, 384000u, 705600u, 768000u
                    };
                    for (size_t i = 0; i < 10u; i++) {
                        if (k_rates[i] >= lo && k_rates[i] <= hi) {
                            caps->supported_rate_mask |= xr_usb_dac_rate_to_mask(k_rates[i]);
                            if (k_rates[i] > caps->max_rate_hz) caps->max_rate_hz = k_rates[i];
                        }
                    }
                } else {
                    const char *q = rt_p;
                    while (*q) {
                        while (*q && !isdigit((unsigned char)*q)) q++;
                        if (!*q) break;
                        char *ep = NULL;
                        unsigned long r = strtoul(q, &ep, 10);
                        if (ep == q) break;
                        uint32_t m = xr_usb_dac_rate_to_mask((uint32_t)r);
                        if (m != 0u) {
                            caps->supported_rate_mask |= m;
                            if ((uint32_t)r > caps->max_rate_hz) caps->max_rate_hz = (uint32_t)r;
                        }
                        q = ep;
                    }
                }
            }
        }
        p = nl ? (nl + 1) : (p + len);
    }

    if ((caps->supported_fmt_mask & (DIJUN_DAC_FMT_S24_3LE | DIJUN_DAC_FMT_S24_LE | DIJUN_DAC_FMT_S32_LE)) != 0u &&
        (caps->supported_rate_mask & (DIJUN_DAC_RATE_176400 | DIJUN_DAC_RATE_352800 | DIJUN_DAC_RATE_705600)) != 0u) {
        caps->supported_fmt_mask |= DIJUN_DAC_FMT_DOP_DSD;
    }
}

int xr_usb_dac_probe_caps(const char *sysroot, struct xr_usb_dac_caps *out_caps)
{
    if (!out_caps) return -EINVAL;
    memset(out_caps, 0, sizeof(*out_caps));
    out_caps->card_idx = -1;

    char path[PATH_MAX];
    char cards_buf[4096];
    if (dac_join_root(path, sizeof(path), sysroot, "/proc/asound/cards") != 0) return -ENAMETOOLONG;
    if (dac_read_file(path, cards_buf, sizeof(cards_buf)) != 0) return -ENOENT;

    char *sp = NULL;
    for (char *line = strtok_r(cards_buf, "\n", &sp); line != NULL;
         line = strtok_r(NULL, "\n", &sp)) {
        while (*line == ' ' || *line == '\t') line++;
        if (!isdigit((unsigned char)*line)) continue;
        char *ep = NULL;
        long card_num = strtol(line, &ep, 10);
        if (ep == line || card_num < 1 || card_num > 31) continue;

        bool is_dp_hdmi = (strstr(line, "HDMI") != NULL ||
                           strstr(line, "DisplayPort") != NULL ||
                           strstr(line, "DP-Audio") != NULL ||
                           strstr(line, "xring-dp") != NULL);
        if (is_dp_hdmi) continue;

        char usbid_rel[64], usbid_path[PATH_MAX], usbid_buf[64];
        snprintf(usbid_rel, sizeof(usbid_rel), "/proc/asound/card%ld/usbid", card_num);
        bool has_usbid = false;
        memset(usbid_buf, 0, sizeof(usbid_buf));
        if (dac_join_root(usbid_path, sizeof(usbid_path), sysroot, usbid_rel) == 0 &&
            dac_read_file(usbid_path, usbid_buf, sizeof(usbid_buf)) == 0) {
            has_usbid = true;
            for (size_t i = 0; usbid_buf[i]; i++) {
                if (usbid_buf[i] == '\r' || usbid_buf[i] == '\n') {
                    usbid_buf[i] = '\0';
                    break;
                }
            }
        }

        bool is_usb = has_usbid ||
                      strstr(line, "USB-Audio") != NULL ||
                      strstr(line, "USB Audio") != NULL ||
                      strstr(line, "USB") != NULL ||
                      strstr(line, "DAC") != NULL ||
                      strstr(line, "Headset") != NULL;
        if (!is_usb) continue;

        out_caps->connected = true;
        out_caps->card_idx = (int32_t)card_num;
        out_caps->max_channels = 2u;
        const char *colon = strchr(line, ':');
        const char *name = colon ? colon + 1 : line;
        while (*name == ' ' || *name == '\t') name++;
        snprintf(out_caps->card_name, sizeof(out_caps->card_name), "%s", name);
        if (has_usbid) {
            snprintf(out_caps->usb_id, sizeof(out_caps->usb_id), "%s", usbid_buf);
        }

        char s0_rel[64], s0_path[PATH_MAX], s0_buf[8192];
        snprintf(s0_rel, sizeof(s0_rel), "/proc/asound/card%ld/stream0", card_num);
        if (dac_join_root(s0_path, sizeof(s0_path), sysroot, s0_rel) == 0 &&
            dac_read_file(s0_path, s0_buf, sizeof(s0_buf)) == 0) {
            parse_stream0_caps(s0_buf, out_caps);
        }
        /* Sensible defaults if stream0 absent (simple UAC1 dongle) */
        if (out_caps->supported_rate_mask == 0u) {
            out_caps->supported_rate_mask = DIJUN_DAC_RATE_44100 | DIJUN_DAC_RATE_48000;
            out_caps->max_rate_hz = 48000u;
        }
        if (out_caps->supported_fmt_mask == 0u) {
            out_caps->supported_fmt_mask = DIJUN_DAC_FMT_S16_LE;
        }
        return 0;
    }
    return -ENODEV;
}

int xr_usb_dac_plan_hw_params(const struct xr_usb_dac_caps *caps,
                              uint32_t req_rate_hz,
                              uint32_t req_channels,
                              uint32_t req_bit_width,
                              bool want_bit_perfect,
                              bool want_dop_dsd,
                              struct xr_usb_dac_hw_plan *out_plan)
{
    if (!caps || !caps->connected || caps->card_idx < 1 || !out_plan) return -ENODEV;
    if (req_channels < 1u || req_channels > 2u) return -EINVAL;
    memset(out_plan, 0, sizeof(*out_plan));

    uint32_t bw = req_bit_width ? req_bit_width : 16u;
    if (bw != 16u && bw != 24u && bw != 32u) return -EINVAL;

    out_plan->card_idx = caps->card_idx;
    out_plan->channels = req_channels;
    out_plan->bit_perfect = want_bit_perfect;

    if (!want_bit_perfect) {
        out_plan->rate_hz = (caps->supported_rate_mask & DIJUN_DAC_RATE_48000) ? 48000u : 44100u;
        /* R4-A2 (R4-10 Fix 4): Allow native S24_3LE / S32_LE on PATH B (non-Bit-Perfect)
         * when natively supported by the USB dongle, eliminating forced 16-bit truncation
         * while falling back cleanly to S16_LE on UAC1-only dongles (and S24_LE only if
         * none of S24_3LE / S32_LE / S16_LE are advertised). */
        if (bw == 32u) {
            if (caps->supported_fmt_mask & DIJUN_DAC_FMT_S32_LE) {
                out_plan->bit_width = 32u;
                out_plan->bytes_per_frame = req_channels * 4u;
                out_plan->alsa_fmt = DIJUN_ALSA_FMT_S32_LE;
                out_plan->tinyalsa_fmt = TINYALSA_PCM_FORMAT_S32_LE;
            } else if (caps->supported_fmt_mask & DIJUN_DAC_FMT_S24_3LE) {
                out_plan->bit_width = 24u;
                out_plan->bytes_per_frame = req_channels * 3u;
                out_plan->alsa_fmt = DIJUN_ALSA_FMT_S24_3LE;
                out_plan->tinyalsa_fmt = TINYALSA_PCM_FORMAT_S24_3LE;
            } else if (caps->supported_fmt_mask & DIJUN_DAC_FMT_S16_LE) {
                out_plan->bit_width = 16u;
                out_plan->bytes_per_frame = req_channels * 2u;
                out_plan->alsa_fmt = DIJUN_ALSA_FMT_S16_LE;
                out_plan->tinyalsa_fmt = TINYALSA_PCM_FORMAT_S16_LE;
            } else if (caps->supported_fmt_mask & DIJUN_DAC_FMT_S24_LE) {
                out_plan->bit_width = 24u;
                out_plan->bytes_per_frame = req_channels * 4u;
                out_plan->alsa_fmt = DIJUN_ALSA_FMT_S24_LE;
                out_plan->tinyalsa_fmt = TINYALSA_PCM_FORMAT_S24_LE;
            } else {
                out_plan->bit_width = 16u;
                out_plan->bytes_per_frame = req_channels * 2u;
                out_plan->alsa_fmt = DIJUN_ALSA_FMT_S16_LE;
                out_plan->tinyalsa_fmt = TINYALSA_PCM_FORMAT_S16_LE;
            }
        } else if (bw == 24u) {
            if (caps->supported_fmt_mask & DIJUN_DAC_FMT_S24_3LE) {
                out_plan->bit_width = 24u;
                out_plan->bytes_per_frame = req_channels * 3u;
                out_plan->alsa_fmt = DIJUN_ALSA_FMT_S24_3LE;
                out_plan->tinyalsa_fmt = TINYALSA_PCM_FORMAT_S24_3LE;
            } else if (caps->supported_fmt_mask & DIJUN_DAC_FMT_S32_LE) {
                out_plan->bit_width = 32u;
                out_plan->bytes_per_frame = req_channels * 4u;
                out_plan->alsa_fmt = DIJUN_ALSA_FMT_S32_LE;
                out_plan->tinyalsa_fmt = TINYALSA_PCM_FORMAT_S32_LE;
            } else if (caps->supported_fmt_mask & DIJUN_DAC_FMT_S16_LE) {
                out_plan->bit_width = 16u;
                out_plan->bytes_per_frame = req_channels * 2u;
                out_plan->alsa_fmt = DIJUN_ALSA_FMT_S16_LE;
                out_plan->tinyalsa_fmt = TINYALSA_PCM_FORMAT_S16_LE;
            } else if (caps->supported_fmt_mask & DIJUN_DAC_FMT_S24_LE) {
                out_plan->bit_width = 24u;
                out_plan->bytes_per_frame = req_channels * 4u;
                out_plan->alsa_fmt = DIJUN_ALSA_FMT_S24_LE;
                out_plan->tinyalsa_fmt = TINYALSA_PCM_FORMAT_S24_LE;
            } else {
                out_plan->bit_width = 16u;
                out_plan->bytes_per_frame = req_channels * 2u;
                out_plan->alsa_fmt = DIJUN_ALSA_FMT_S16_LE;
                out_plan->tinyalsa_fmt = TINYALSA_PCM_FORMAT_S16_LE;
            }
        } else {
            if (caps->supported_fmt_mask & DIJUN_DAC_FMT_S24_3LE) {
                out_plan->bit_width = 24u;
                out_plan->bytes_per_frame = req_channels * 3u;
                out_plan->alsa_fmt = DIJUN_ALSA_FMT_S24_3LE;
                out_plan->tinyalsa_fmt = TINYALSA_PCM_FORMAT_S24_3LE;
            } else if (caps->supported_fmt_mask & DIJUN_DAC_FMT_S32_LE) {
                out_plan->bit_width = 32u;
                out_plan->bytes_per_frame = req_channels * 4u;
                out_plan->alsa_fmt = DIJUN_ALSA_FMT_S32_LE;
                out_plan->tinyalsa_fmt = TINYALSA_PCM_FORMAT_S32_LE;
            } else if (caps->supported_fmt_mask & DIJUN_DAC_FMT_S16_LE) {
                out_plan->bit_width = 16u;
                out_plan->bytes_per_frame = req_channels * 2u;
                out_plan->alsa_fmt = DIJUN_ALSA_FMT_S16_LE;
                out_plan->tinyalsa_fmt = TINYALSA_PCM_FORMAT_S16_LE;
            } else if (caps->supported_fmt_mask & DIJUN_DAC_FMT_S24_LE) {
                out_plan->bit_width = 24u;
                out_plan->bytes_per_frame = req_channels * 4u;
                out_plan->alsa_fmt = DIJUN_ALSA_FMT_S24_LE;
                out_plan->tinyalsa_fmt = TINYALSA_PCM_FORMAT_S24_LE;
            } else {
                out_plan->bit_width = 16u;
                out_plan->bytes_per_frame = req_channels * 2u;
                out_plan->alsa_fmt = DIJUN_ALSA_FMT_S16_LE;
                out_plan->tinyalsa_fmt = TINYALSA_PCM_FORMAT_S16_LE;
            }
        }
        return 0;
    }

    /* Bit-Perfect native sample-rate matching (bypassing 48 kHz system resampler) */
    uint32_t req_mask = xr_usb_dac_rate_to_mask(req_rate_hz);
    if (req_mask != 0u && (caps->supported_rate_mask & req_mask) != 0u) {
        out_plan->rate_hz = req_rate_hz;
    } else {
        /* Pick nearest supported rate in same clock family (44.1k vs 48k) to avoid non-integer SRC */
        bool fam44 = (req_rate_hz % 44100u == 0u);
        static const uint32_t k_f44[5] = { 705600u, 352800u, 176400u, 88200u, 44100u };
        static const uint32_t k_f48[5] = { 768000u, 384000u, 192000u, 96000u, 48000u };
        const uint32_t *fam = fam44 ? k_f44 : k_f48;
        uint32_t picked = 0u;
        for (size_t i = 0; i < 5u; i++) {
            if ((caps->supported_rate_mask & xr_usb_dac_rate_to_mask(fam[i])) != 0u) {
                picked = fam[i];
                if (fam[i] <= req_rate_hz) break;
            }
        }
        if (picked == 0u) {
            picked = (caps->supported_rate_mask & DIJUN_DAC_RATE_48000) ? 48000u :
                     (caps->max_rate_hz ? caps->max_rate_hz : 48000u);
        }
        out_plan->rate_hz = picked;
    }

    /* Select native hardware PCM container without bit-depth truncation */
    if (bw == 32u) {
        if (caps->supported_fmt_mask & DIJUN_DAC_FMT_S32_LE) {
            out_plan->bit_width = 32u;
            out_plan->bytes_per_frame = req_channels * 4u;
            out_plan->alsa_fmt = DIJUN_ALSA_FMT_S32_LE;
            out_plan->tinyalsa_fmt = TINYALSA_PCM_FORMAT_S32_LE;
        } else if (caps->supported_fmt_mask & DIJUN_DAC_FMT_S24_3LE) {
            out_plan->bit_width = 24u;
            out_plan->bytes_per_frame = req_channels * 3u;
            out_plan->alsa_fmt = DIJUN_ALSA_FMT_S24_3LE;
            out_plan->tinyalsa_fmt = TINYALSA_PCM_FORMAT_S24_3LE;
        } else if (caps->supported_fmt_mask & DIJUN_DAC_FMT_S24_LE) {
            out_plan->bit_width = 24u;
            out_plan->bytes_per_frame = req_channels * 4u;
            out_plan->alsa_fmt = DIJUN_ALSA_FMT_S24_LE;
            out_plan->tinyalsa_fmt = TINYALSA_PCM_FORMAT_S24_LE;
        } else {
            out_plan->bit_width = 16u;
            out_plan->bytes_per_frame = req_channels * 2u;
            out_plan->alsa_fmt = DIJUN_ALSA_FMT_S16_LE;
            out_plan->tinyalsa_fmt = TINYALSA_PCM_FORMAT_S16_LE;
        }
    } else if (bw == 24u) {
        if (caps->supported_fmt_mask & DIJUN_DAC_FMT_S24_3LE) {
            out_plan->bit_width = 24u;
            out_plan->bytes_per_frame = req_channels * 3u;
            out_plan->alsa_fmt = DIJUN_ALSA_FMT_S24_3LE;
            out_plan->tinyalsa_fmt = TINYALSA_PCM_FORMAT_S24_3LE;
        } else if (caps->supported_fmt_mask & DIJUN_DAC_FMT_S32_LE) {
            out_plan->bit_width = 32u;
            out_plan->bytes_per_frame = req_channels * 4u;
            out_plan->alsa_fmt = DIJUN_ALSA_FMT_S32_LE;
            out_plan->tinyalsa_fmt = TINYALSA_PCM_FORMAT_S32_LE;
        } else if (caps->supported_fmt_mask & DIJUN_DAC_FMT_S24_LE) {
            out_plan->bit_width = 24u;
            out_plan->bytes_per_frame = req_channels * 4u;
            out_plan->alsa_fmt = DIJUN_ALSA_FMT_S24_LE;
            out_plan->tinyalsa_fmt = TINYALSA_PCM_FORMAT_S24_LE;
        } else {
            out_plan->bit_width = 16u;
            out_plan->bytes_per_frame = req_channels * 2u;
            out_plan->alsa_fmt = DIJUN_ALSA_FMT_S16_LE;
            out_plan->tinyalsa_fmt = TINYALSA_PCM_FORMAT_S16_LE;
        }
    } else {
        if (caps->supported_fmt_mask & DIJUN_DAC_FMT_S16_LE) {
            out_plan->bit_width = 16u;
            out_plan->bytes_per_frame = req_channels * 2u;
            out_plan->alsa_fmt = DIJUN_ALSA_FMT_S16_LE;
            out_plan->tinyalsa_fmt = TINYALSA_PCM_FORMAT_S16_LE;
        } else if (caps->supported_fmt_mask & DIJUN_DAC_FMT_S32_LE) {
            out_plan->bit_width = 32u;
            out_plan->bytes_per_frame = req_channels * 4u;
            out_plan->alsa_fmt = DIJUN_ALSA_FMT_S32_LE;
            out_plan->tinyalsa_fmt = TINYALSA_PCM_FORMAT_S32_LE;
        } else {
            out_plan->bit_width = 24u;
            out_plan->bytes_per_frame = req_channels * 3u;
            out_plan->alsa_fmt = DIJUN_ALSA_FMT_S24_3LE;
            out_plan->tinyalsa_fmt = TINYALSA_PCM_FORMAT_S24_3LE;
        }
    }

    if (want_dop_dsd && out_plan->bit_width >= 24u &&
        (out_plan->rate_hz == 176400u || out_plan->rate_hz == 352800u || out_plan->rate_hz == 705600u)) {
        out_plan->dop_dsd_rate = (out_plan->rate_hz == 705600u) ? 256u :
                                 (out_plan->rate_hz == 352800u) ? 128u : 64u;
    }
    return 0;
}

int xr_usb_dac_plan_native_dsd_hw_params(const struct xr_usb_dac_caps *caps,
                                         uint32_t req_rate_hz,
                                         uint32_t req_channels,
                                         uint32_t req_bit_width,
                                         struct xr_usb_dac_hw_plan *out_plan)
{
    if (!caps || !caps->connected || caps->card_idx < 1 || !out_plan) return -ENODEV;
    if (req_channels != 2u || req_bit_width != 32u) return -EINVAL;
    memset(out_plan, 0, sizeof(*out_plan));

    if ((caps->supported_fmt_mask & DIJUN_DAC_FMT_DSD_U32_BE) == 0u) {
        return -ENOTSUP;
    }
    /* Linux SNDRV_PCM_FORMAT_DSD_U32_BE packs 32 DSD bits per 32-bit frame:
     * 88200Hz -> DSD64 (2.8224 MHz), 176400Hz -> DSD128 (5.6448 MHz),
     * 352800Hz -> DSD256 (11.2896 MHz), 705600Hz -> DSD512 (22.5792 MHz). */
    uint32_t dsd_mult = 0u;
    switch (req_rate_hz) {
    case 88200u:  dsd_mult = 64u;  break;
    case 176400u: dsd_mult = 128u; break;
    case 352800u: dsd_mult = 256u; break;
    case 705600u: dsd_mult = 512u; break;
    default:      return -EINVAL;
    }
    uint32_t rmask = xr_usb_dac_rate_to_mask(req_rate_hz);
    if (rmask == 0u || (caps->supported_rate_mask & rmask) == 0u) {
        return -ENOTSUP;
    }
    out_plan->card_idx = caps->card_idx;
    out_plan->rate_hz = req_rate_hz;
    out_plan->channels = req_channels;
    out_plan->bit_width = 32u;
    out_plan->bytes_per_frame = req_channels * 4u;
    out_plan->alsa_fmt = DIJUN_ALSA_FMT_DSD_U32_BE;
    out_plan->tinyalsa_fmt = TINYALSA_PCM_FORMAT_S32_LE;
    out_plan->dop_dsd_rate = dsd_mult;
    out_plan->bit_perfect = true;
    return 0;
}

void xr_usb_dac_pack_s32_to_s24_le(const uint8_t *src_s32, uint8_t *dst_s24, size_t n_samples)
{
    if (!src_s32 || !dst_s24) return;
    for (size_t i = 0u; i < n_samples; i++) {
        const uint8_t *ps = src_s32 + i * 4u;
        uint8_t *pd = dst_s24 + i * 4u;
        uint32_t u32 = (uint32_t)ps[0] | ((uint32_t)ps[1] << 8u) |
                       ((uint32_t)ps[2] << 16u) | ((uint32_t)ps[3] << 24u);
        int32_t s32 = 0;
        memcpy(&s32, &u32, sizeof(s32));
        int32_t s24 = (s32 < 0)
                          ? (int32_t)(~((~(uint32_t)s32) >> 8u))
                          : (int32_t)((uint32_t)s32 >> 8u);
        uint32_t out_u = 0u;
        memcpy(&out_u, &s24, sizeof(out_u));
        pd[0] = (uint8_t)(out_u & 0xFFu);
        pd[1] = (uint8_t)((out_u >> 8u) & 0xFFu);
        pd[2] = (uint8_t)((out_u >> 16u) & 0xFFu);
        pd[3] = (uint8_t)((out_u >> 24u) & 0xFFu);
    }
}

uint32_t xr_usb_dac_detect_dop_marker_fmt(const uint8_t *pcm_bytes,
                                          size_t byte_len,
                                          uint32_t sample_rate_hz,
                                          uint32_t bit_width,
                                          uint32_t channels,
                                          uint32_t sample_fmt)
{
    if (!pcm_bytes || channels != 2u || (bit_width != 24u && bit_width != 32u)) return 0u;
    if (sample_rate_hz != 176400u && sample_rate_hz != 352800u && sample_rate_hz != 705600u) return 0u;

    uint32_t sb = 0u;
    uint32_t msb_off = 0u;
    switch (sample_fmt) {
    case DIJUN_ALSA_FMT_S24_3LE:
        sb = 3u;
        msb_off = 2u;
        break;
    case DIJUN_ALSA_FMT_S24_LE:
        sb = 4u;
        msb_off = 2u; /* right-aligned 24-bit in 32-bit slot: [LSB, MID, MSB, sign-ext] */
        break;
    case DIJUN_ALSA_FMT_S32_LE:
        sb = 4u;
        msb_off = 3u; /* left-aligned 24/32-bit in 32-bit slot: [0, LSB, MID, MSB] */
        break;
    default:
        return 0u;
    }

    uint32_t bpf = sb * channels;
    size_t n_frames = byte_len / bpf;
    if (n_frames < 8u) return 0u;
    if (n_frames > 32u) n_frames = 32u;

    /* DoP v1.1 spec: MSB byte of each 24-bit sample alternates 0x05, 0xFA on every consecutive frame */
    uint8_t first_m = pcm_bytes[msb_off];
    if (first_m != 0x05u && first_m != 0xFAu) return 0u;

    for (size_t f = 0; f < n_frames; f++) {
        uint8_t expect = (f & 1u) ? (uint8_t)(first_m ^ 0xFFu) : first_m;
        uint8_t ml = pcm_bytes[f * bpf + msb_off];
        uint8_t mr = pcm_bytes[f * bpf + sb + msb_off];
        if (ml != expect || mr != expect) return 0u;
    }
    return (sample_rate_hz == 705600u) ? 256u :
           (sample_rate_hz == 352800u) ? 128u : 64u;
}

uint32_t xr_usb_dac_detect_dop_marker(const uint8_t *pcm_bytes,
                                      size_t byte_len,
                                      uint32_t sample_rate_hz,
                                      uint32_t bit_width,
                                      uint32_t channels)
{
    uint32_t fmt = (bit_width == 24u) ? DIJUN_ALSA_FMT_S24_3LE :
                   (bit_width == 32u) ? DIJUN_ALSA_FMT_S32_LE : 0u;
    return xr_usb_dac_detect_dop_marker_fmt(pcm_bytes, byte_len, sample_rate_hz,
                                            bit_width, channels, fmt);
}

#ifdef __linux__
static void alsa_mask_set(struct snd_mask *m, unsigned int bit)
{
    if (bit < 256u) m->bits[bit >> 5] |= (1u << (bit & 31u));
}

static void alsa_interval_set_exact(struct snd_interval *iv, unsigned int val)
{
    iv->min = val;
    iv->max = val;
    iv->openmin = 0u;
    iv->openmax = 0u;
    iv->integer = 1u;
    iv->empty = 0u;
}

static void alsa_hw_params_any(struct snd_pcm_hw_params *p)
{
    memset(p, 0, sizeof(*p));
    for (int i = SNDRV_PCM_HW_PARAM_FIRST_MASK; i <= SNDRV_PCM_HW_PARAM_LAST_MASK; i++) {
        struct snd_mask *m = &p->masks[i - SNDRV_PCM_HW_PARAM_FIRST_MASK];
        memset(m->bits, 0xFF, sizeof(m->bits));
    }
    for (int i = SNDRV_PCM_HW_PARAM_FIRST_INTERVAL; i <= SNDRV_PCM_HW_PARAM_LAST_INTERVAL; i++) {
        struct snd_interval *iv = &p->intervals[i - SNDRV_PCM_HW_PARAM_FIRST_INTERVAL];
        iv->min = 0u;
        iv->max = UINT_MAX;
    }
    p->rmask = ~0u;
    p->cmask = 0u;
    p->info = ~0u;
}
#endif

int xr_usb_dac_alsa_open_hw(const char *sysroot,
                            const struct xr_usb_dac_hw_plan *plan,
                            int *out_fd)
{
    if (!plan || plan->card_idx < 1 || !out_fd) return -EINVAL;
    *out_fd = -1;
#ifdef __linux__
    char rel[64], dev_path[PATH_MAX];
    snprintf(rel, sizeof(rel), "/dev/snd/pcmC%dD0p", plan->card_idx);
    if (dac_join_root(dev_path, sizeof(dev_path), sysroot, rel) != 0) return -ENAMETOOLONG;

    int fd = open(dev_path, O_RDWR | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return -errno;

    uint32_t period_frames = plan->rate_hz / 50u; /* 20 ms period */
    if (period_frames < 256u) period_frames = 256u;

    /* R4-A2 (R4-10 Fix 3/4): Keep O_NONBLOCK so unplug/stall never blocks 10s in ALSA
     * (paired with bounded poll(POLLOUT) retry in xr_audio_backend.c) and request 6 periods
     * (120ms jitter cushion) with automatic fallback to 4 periods if hw_params rejects 6. */
    static const uint32_t k_try_periods[2] = { 6u, 4u };
    int hw_err = -EINVAL;
    for (size_t pi = 0u; pi < 2u; pi++) {
        struct snd_pcm_hw_params hwp;
        alsa_hw_params_any(&hwp);

        memset(&hwp.masks[SNDRV_PCM_HW_PARAM_ACCESS - SNDRV_PCM_HW_PARAM_FIRST_MASK], 0, sizeof(struct snd_mask));
        alsa_mask_set(&hwp.masks[SNDRV_PCM_HW_PARAM_ACCESS - SNDRV_PCM_HW_PARAM_FIRST_MASK],
                      SNDRV_PCM_ACCESS_RW_INTERLEAVED);

        memset(&hwp.masks[SNDRV_PCM_HW_PARAM_FORMAT - SNDRV_PCM_HW_PARAM_FIRST_MASK], 0, sizeof(struct snd_mask));
        alsa_mask_set(&hwp.masks[SNDRV_PCM_HW_PARAM_FORMAT - SNDRV_PCM_HW_PARAM_FIRST_MASK],
                      plan->alsa_fmt);

        alsa_interval_set_exact(&hwp.intervals[SNDRV_PCM_HW_PARAM_CHANNELS - SNDRV_PCM_HW_PARAM_FIRST_INTERVAL],
                                plan->channels);
        alsa_interval_set_exact(&hwp.intervals[SNDRV_PCM_HW_PARAM_RATE - SNDRV_PCM_HW_PARAM_FIRST_INTERVAL],
                                plan->rate_hz);
        alsa_interval_set_exact(&hwp.intervals[SNDRV_PCM_HW_PARAM_PERIOD_SIZE - SNDRV_PCM_HW_PARAM_FIRST_INTERVAL],
                                period_frames);
        alsa_interval_set_exact(&hwp.intervals[SNDRV_PCM_HW_PARAM_PERIODS - SNDRV_PCM_HW_PARAM_FIRST_INTERVAL],
                                k_try_periods[pi]);

        if (ioctl(fd, SNDRV_PCM_IOCTL_HW_PARAMS, &hwp) == 0) {
            hw_err = 0;
            break;
        }
        hw_err = -errno;
        if (hw_err == -ENODEV || hw_err == -EBADFD || hw_err == -EIO) {
            break;
        }
    }
    if (hw_err != 0) {
        close(fd);
        return hw_err;
    }
    if (ioctl(fd, SNDRV_PCM_IOCTL_PREPARE) < 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    *out_fd = fd;
    return 0;
#else
    (void)sysroot;
    return -ENOTSUP;
#endif
}
