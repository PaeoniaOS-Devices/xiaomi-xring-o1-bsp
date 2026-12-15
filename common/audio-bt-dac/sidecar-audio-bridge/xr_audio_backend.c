/* SPDX-License-Identifier: Apache-2.0
 * xr_audio_backend.c - XRING O1 Stage B audio backend with zero-copy memfd SPSC ring,
 * OS4.0.5.0 audio_route_config.xml / tinyalsav2 / audio.service-aidl integration,
 * Post-W48 Full-Power Dual-Speaker Acoustics (18dB/409 + CAL_R gating + 200% vocal boost
 * + landscape 180-deg pre-crossover L/R swap + Original/SpatialDap dual sound effect backend),
 * Type-C zero-pop 15ms mute-ramp + External USB DAC Bit-Perfect hardware passthrough,
 * Track D ADSP bidirectional silent incall-rec (pcmC0D15c), and W47 BT Grand Slam.
 */
#define _GNU_SOURCE
#include "xr_audio_backend.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#ifdef __linux__
#include <sound/asound.h>
#endif
#if defined(DIJUN_DEV_TAP) && (DIJUN_DEV_TAP != 0)
#include "uniodeck_audio_tap_server.h"
#endif

_Static_assert(sizeof(struct tinyalsa_pcm_config) == 64,
               "tinyalsa_pcm_config size must be 64 bytes");

/* Linux kernel <uapi/sound/asound.h> snd_xferi for direct USB DAC/ADC ioctl xfer */
struct xr_alsa_xferi {
    int64_t       result;
    void         *buf;
    unsigned long frames;
};

#define XR_SNDRV_PCM_IOCTL_PREPARE       _IO('A', 0x40)
#define XR_SNDRV_PCM_IOCTL_DROP          _IO('A', 0x43)
#define XR_SNDRV_PCM_IOCTL_WRITEI_FRAMES _IOWR('A', 0x50, struct xr_alsa_xferi)
#define XR_SNDRV_PCM_IOCTL_READI_FRAMES  _IOWR('A', 0x51, struct xr_alsa_xferi)

#define XR_AUDIO_CSDSP_PRESET_DEFAULT    "/data/vendor/dijun/audio_csdsp_preset"
#define XR_AUDIO_CAP_MAX_CH              4u
#define XR_AUDIO_CAP_STAGE_FRAMES        512u

static int xr_open_parent_opath(const char *path, char *leaf_out, size_t leaf_cap) {
    if (!path || path[0] == '\0' || !leaf_out || leaf_cap < 2u) return -EINVAL;
    size_t plen = strlen(path);
    if (path[plen - 1u] == '/') return -EISDIR;

    const char *p = path;
    bool is_abs = (*p == '/');
    while (*p == '/') p++;
    if (*p == '\0') return -EISDIR;

    int cur_fd = open(is_abs ? "/" : ".", O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (cur_fd < 0) return -errno;

    for (;;) {
        const char *seg = p;
        while (*p != '\0' && *p != '/') p++;
        size_t slen = (size_t)(p - seg);
        const char *next = p;
        while (*next == '/') next++;
        bool is_last = (*next == '\0');

        if (slen == 0u) {
            close(cur_fd);
            return -EINVAL;
        }
        if (slen == 2u && seg[0] == '.' && seg[1] == '.') {
            close(cur_fd);
            return -EPERM;
        }
        if (slen == 1u && seg[0] == '.') {
            if (is_last) {
                close(cur_fd);
                return -EISDIR;
            }
            p = next;
            continue;
        }
        if (slen > NAME_MAX || slen >= 256u) {
            close(cur_fd);
            return -ENAMETOOLONG;
        }
        if (is_last) {
            if (slen >= leaf_cap) {
                close(cur_fd);
                return -ENAMETOOLONG;
            }
            memcpy(leaf_out, seg, slen);
            leaf_out[slen] = '\0';
            return cur_fd;
        }
        char comp[256];
        memcpy(comp, seg, slen);
        comp[slen] = '\0';
        int nfd = openat(cur_fd, comp, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        int err = (nfd < 0) ? -errno : 0;
        close(cur_fd);
        if (nfd < 0) return err ? err : -ENOENT;
        cur_fd = nfd;
        p = next;
    }
}

static int xr_stat_reg_nofollow(const char *path, struct stat *st_out) {
    if (!st_out) return -EINVAL;
    char leaf[256];
    int dfd = xr_open_parent_opath(path, leaf, sizeof(leaf));
    if (dfd < 0) return dfd;
    int rc = fstatat(dfd, leaf, st_out, AT_SYMLINK_NOFOLLOW);
    int err = (rc < 0) ? -errno : 0;
    close(dfd);
    if (rc < 0) return err ? err : -ENOENT;
    if (S_ISLNK(st_out->st_mode)) return -ELOOP;
    if (!S_ISREG(st_out->st_mode)) return -EINVAL;
    return 0;
}

static int xr_open_reg_nofollow(const char *path, int flags, mode_t mode) {
    char leaf[256];
    int dfd = xr_open_parent_opath(path, leaf, sizeof(leaf));
    if (dfd < 0) return dfd;
    int fd = openat(dfd, leaf, flags | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, mode);
    int err = (fd < 0) ? -errno : 0;
    close(dfd);
    if (fd < 0) return err ? err : -ENOENT;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    return fd;
}

static ssize_t xr_read_small_fd(int fd, void *buf, size_t cap) {
    if (fd < 0 || !buf || cap == 0u) return -EINVAL;
    uint8_t *dst = (uint8_t *)buf;
    size_t got = 0u;
    while (got < cap) {
        ssize_t n = read(fd, dst + got, cap - got);
        if (n > 0) {
            got += (size_t)n;
            continue;
        }
        if (n == 0) break;
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
        return (got > 0u) ? (ssize_t)got : -errno;
    }
    return (ssize_t)got;
}

static bool xr_parse_long_strict(const char *s, long *out) {
    if (!s || !out) return false;
    while (*s == ' ' || *s == '\t') s++;
    if (*s == '\0') return false;
    char *endp = NULL;
    errno = 0;
    long v = strtol(s, &endp, 10);
    if (errno == ERANGE || endp == s) return false;
    while (*endp == ' ' || *endp == '\t' || *endp == '\r' || *endp == '\n') endp++;
    if (*endp != '\0') return false;
    *out = v;
    return true;
}

/* F-1 cirrus-csdsp optional read-only preset tag reader (default "stock" / off).
 * Strictly NEVER replaces factory .wmfw/.bin or raises gain above 0.00 dB. */
static void xr_audio_read_csdsp_preset_tag(char *out, size_t cap) {
    if (!out || cap == 0u) return;
    snprintf(out, cap, "stock");
    const char *path = getenv("DIJUN_AUDIO_CSDSP_PRESET_PATH");
    if (!path || path[0] == '\0') path = XR_AUDIO_CSDSP_PRESET_DEFAULT;
    int fd = xr_open_reg_nofollow(path, O_RDONLY, 0);
    if (fd < 0) return;
    char buf[256];
    memset(buf, 0, sizeof(buf));
    ssize_t nr = xr_read_small_fd(fd, buf, sizeof(buf) - 1u);
    bool overflowed = false;
    if (nr == (ssize_t)(sizeof(buf) - 1u)) {
        char extra = 0;
        if (xr_read_small_fd(fd, &extra, 1u) > 0) {
            overflowed = true;
        }
    }
    close(fd);
    if (nr <= 0 || overflowed) return;
    if (memchr(buf, '\0', (size_t)nr) != NULL) return;
    buf[nr] = '\0';
    char *s = buf;
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') s++;
    size_t len = strlen(s);
    while (len > 0u && (s[len - 1u] == ' ' || s[len - 1u] == '\t' ||
                        s[len - 1u] == '\r' || s[len - 1u] == '\n')) {
        s[--len] = '\0';
    }
    if (len == 0u || len > 48u || strcmp(s, "0") == 0 ||
        strcmp(s, "off") == 0 || strcmp(s, "stock") == 0 ||
        strcmp(s, ".") == 0 || strstr(s, "..") != NULL) {
        return;
    }
    for (size_t i = 0u; i < len; i++) {
        unsigned char ch = (unsigned char)s[i];
        bool ok = ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                   (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' || ch == '.');
        if (!ok) return;
    }
    snprintf(out, cap, "%s", s);
}

static pthread_mutex_t g_br_diag_mu = PTHREAD_MUTEX_INITIALIZER;
static bool g_br_diag_capped = false;
static bool g_br_diag_id_logged = false;
static char g_br_diag_path_cached[256] = {0};
static char g_br_diag_boot_id[48] = {0};

static uint64_t br_mono_ms(void) {
    struct timespec ts = {0, 0};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)(ts.tv_nsec / 1000000l);
}

static uint32_t xr_crc32_update(uint32_t crc, const uint8_t *buf, size_t len) {
    uint32_t c = ~crc;
    for (size_t i = 0; i < len; i++) {
        c ^= (uint32_t)buf[i];
        for (int b = 0; b < 8; b++) {
            uint32_t mask = (uint32_t)(-(int32_t)(c & 1u));
            c = (c >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~c;
}

static void br_write_all(int fd, const char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            break;
        }
        off += (size_t)n;
    }
}

static void br_read_boot_id_locked(void) {
    if (g_br_diag_boot_id[0] != '\0') return;
    int fd = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd >= 0) {
        struct stat st;
        ssize_t nr = (fstat(fd, &st) == 0 && S_ISREG(st.st_mode))
                         ? xr_read_small_fd(fd, g_br_diag_boot_id, sizeof(g_br_diag_boot_id) - 1u)
                         : -1;
        close(fd);
        if (nr > 0) {
            g_br_diag_boot_id[nr] = '\0';
            for (ssize_t i = 0; i < nr; i++) {
                if (g_br_diag_boot_id[i] == '\n' || g_br_diag_boot_id[i] == '\r') {
                    g_br_diag_boot_id[i] = '\0';
                    break;
                }
            }
            if (g_br_diag_boot_id[0] != '\0') return;
        }
    }
    snprintf(g_br_diag_boot_id, sizeof(g_br_diag_boot_id), "unknown");
}

static const char *br_resolve_diag_path(void) {
    const char *env = getenv("DIJUN_AUDIO_BRIDGE_DIAG_LOG");
    if (env && env[0] != '\0') return env;
    return XR_AUDIO_DIAG_LOG_DEFAULT;
}

static void br_diag_write_line_fd_locked(int fd, const char *body) {
    if (fd < 0 || g_br_diag_capped || !body) return;
    char line[512];
    int n = snprintf(line, sizeof(line), "[audio-bridge] mono_ms=%llu pid=%d uid=%u %s\n",
                     (unsigned long long)br_mono_ms(),
                     (int)getpid(), (unsigned)getuid(), body);
    if (n <= 0) return;
    size_t ulen = ((size_t)n < sizeof(line)) ? (size_t)n : (sizeof(line) - 1u);

    struct stat sb;
    size_t cur_sz = 0;
    if (fstat(fd, &sb) == 0 && sb.st_size > 0) {
        cur_sz = (size_t)sb.st_size;
    }
    const size_t cap_reserve = 112u;
    if (cur_sz + ulen + cap_reserve <= XR_AUDIO_DIAG_CAP_BYTES) {
        br_write_all(fd, line, ulen);
        return;
    }
    g_br_diag_capped = true;
    char cap_line[112];
    int cn = snprintf(cap_line, sizeof(cap_line),
                      "[audio-bridge] mono_ms=%llu pid=%d log-cap-reached bytes=%zu limit=%u capped=1\n",
                      (unsigned long long)br_mono_ms(), (int)getpid(),
                      cur_sz, (unsigned)XR_AUDIO_DIAG_CAP_BYTES);
    if (cn > 0) {
        size_t culen = ((size_t)cn < sizeof(cap_line)) ? (size_t)cn : (sizeof(cap_line) - 1u);
        if (cur_sz + culen <= XR_AUDIO_DIAG_CAP_BYTES) {
            br_write_all(fd, cap_line, culen);
        }
    }
}

static int br_diag_open_and_init_locked(void) {
    const char *path = br_resolve_diag_path();
    if (strcmp(g_br_diag_path_cached, path) != 0) {
        g_br_diag_capped = false;
        g_br_diag_id_logged = false;
        snprintf(g_br_diag_path_cached, sizeof(g_br_diag_path_cached), "%s", path);
    }
    br_read_boot_id_locked();
    int fd = -1;
    if (!g_br_diag_capped || !g_br_diag_id_logged) {
        fd = xr_open_reg_nofollow(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
        if (fd >= 0) {
            struct stat sb;
            if (fstat(fd, &sb) == 0 && (size_t)sb.st_size >= XR_AUDIO_DIAG_CAP_BYTES) {
                g_br_diag_capped = true;
            }
        }
    }
    if (!g_br_diag_id_logged) {
        g_br_diag_id_logged = true;
        char id_body[256];
        snprintf(id_body, sizeof(id_body),
                 "vdi-build component=audio-bridge tag=%s boot=%s capped=%d",
                 XR_AUDIO_BRIDGE_BUILD_TAG, g_br_diag_boot_id, g_br_diag_capped ? 1 : 0);
        br_diag_write_line_fd_locked(fd, id_body);

        int kfd = open("/dev/kmsg", O_WRONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (kfd >= 0) {
            char kline[320];
            int kn = snprintf(kline, sizeof(kline),
                              "<6>dijun_audio_bridge: %s pid=%d uid=%u\n",
                              id_body, (int)getpid(), (unsigned)getuid());
            if (kn > 0) {
                size_t uk = ((size_t)kn < sizeof(kline)) ? (size_t)kn : (sizeof(kline) - 1u);
                br_write_all(kfd, kline, uk);
            }
            close(kfd);
        }
    }
    return fd;
}

static void bridge_diag_logf(const char *fmt, ...)
    __attribute__((format(printf, 1, 2)));

static void bridge_diag_logf(const char *fmt, ...) {
    if (!fmt) return;
    char body[384];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(body, sizeof(body), fmt, ap);
    va_end(ap);
    if (n < 0) return;
    body[sizeof(body) - 1u] = '\0';

    pthread_mutex_lock(&g_br_diag_mu);
    int fd = br_diag_open_and_init_locked();
    if (fd >= 0) {
        br_diag_write_line_fd_locked(fd, body);
        close(fd);
    }
    pthread_mutex_unlock(&g_br_diag_mu);
}

static const char *out_route_to_xml_path_for_dev(uint32_t route_id, uint32_t pcm_dev, bool in_call) {
    if (in_call) {
        switch (route_id) {
        case DIJUN_AUDIO_ROUTE_EARPIECE:      return "playback voice earpiece";
        case DIJUN_AUDIO_ROUTE_WIRED_HEADSET: return "playback voice wired headset";
        case DIJUN_AUDIO_ROUTE_WIRED_HEADPHN: return "playback voice wired headphone";
        case DIJUN_AUDIO_ROUTE_USB_HEADSET:   return "playback voice usb headset";
        case DIJUN_AUDIO_ROUTE_BT_SCO:        return "playback voice bluetooth sco out";
        default:                              return "playback voice speaker";
        }
    }
    if (pcm_dev == 0u) {
        switch (route_id) {
        case DIJUN_AUDIO_ROUTE_SPEAKER:       return "playback ull speaker";
        case DIJUN_AUDIO_ROUTE_EARPIECE:      return "playback ull earpiece";
        case DIJUN_AUDIO_ROUTE_WIRED_HEADSET: return "playback ull wired headset";
        case DIJUN_AUDIO_ROUTE_WIRED_HEADPHN: return "playback ull wired headphone";
        default:                              return NULL;
        }
    }
    if (pcm_dev == 2u) {
        switch (route_id) {
        case DIJUN_AUDIO_ROUTE_EARPIECE:      return "playback deepbuffer earpiece";
        case DIJUN_AUDIO_ROUTE_WIRED_HEADSET: return "playback deepbuffer wired headset";
        case DIJUN_AUDIO_ROUTE_WIRED_HEADPHN: return "playback deepbuffer wired headphone";
        case DIJUN_AUDIO_ROUTE_USB_HEADSET:   return "playback deepbuffer usb headset";
        case DIJUN_AUDIO_ROUTE_BT_SCO:        return "playback deepbuffer bluetooth sco out";
        case DIJUN_AUDIO_ROUTE_BT_A2DP:       return "playback deepbuffer bluetooth a2dp out";
        case DIJUN_AUDIO_ROUTE_DP_AUX:        return "playback deepbuffer hdmi out";
        default:                              return "playback deepbuffer speaker";
        }
    }
    if (pcm_dev == 3u) {
        switch (route_id) {
        case DIJUN_AUDIO_ROUTE_EARPIECE:      return "playback with haptic earpiece";
        case DIJUN_AUDIO_ROUTE_WIRED_HEADSET: return "playback with haptic wired headset";
        case DIJUN_AUDIO_ROUTE_WIRED_HEADPHN: return "playback with haptic wired headphone";
        case DIJUN_AUDIO_ROUTE_USB_HEADSET:   return "playback with haptic usb headset";
        case DIJUN_AUDIO_ROUTE_BT_SCO:        return "playback with haptic bluetooth sco out";
        case DIJUN_AUDIO_ROUTE_BT_A2DP:       return "playback with haptic bluetooth a2dp out";
        case DIJUN_AUDIO_ROUTE_DP_AUX:        return "playback with haptic hdmi out";
        default:                              return "playback with haptic speaker";
        }
    }
    if (pcm_dev != 1u) {
        return NULL;
    }
    switch (route_id) {
    case DIJUN_AUDIO_ROUTE_EARPIECE:      return "playback primary earpiece";
    case DIJUN_AUDIO_ROUTE_WIRED_HEADSET: return "playback primary wired headset";
    case DIJUN_AUDIO_ROUTE_WIRED_HEADPHN: return "playback primary wired headphone";
    case DIJUN_AUDIO_ROUTE_USB_HEADSET:   return "playback primary usb headset";
    case DIJUN_AUDIO_ROUTE_BT_SCO:        return "playback primary bluetooth sco out";
    case DIJUN_AUDIO_ROUTE_BT_A2DP:       return "playback primary bluetooth a2dp out";
    case DIJUN_AUDIO_ROUTE_DP_AUX:        return "playback primary hdmi out";
    default:                              return "playback primary speaker";
    }
}

static const char *out_route_to_xml_path(uint32_t route_id, bool low_latency, bool in_call) {
    if (in_call) {
        return out_route_to_xml_path_for_dev(route_id, 1u, true);
    }
    if (low_latency) {
        const char *ull = out_route_to_xml_path_for_dev(route_id, 0u, false);
        if (ull) return ull;
    }
    return out_route_to_xml_path_for_dev(route_id, 1u, false);
}

static const char *in_route_to_xml_path(uint32_t route_id, bool in_call) {
    if (in_call) {
        switch (route_id) {
        case DIJUN_AUDIO_ROUTE_HEADSET_MIC: return "record voice wired headset mic";
        case DIJUN_AUDIO_ROUTE_USB_MIC:     return "record voice usb headset mic";
        case DIJUN_AUDIO_ROUTE_BT_SCO_MIC:  return "record voice bluetooth sco headset in";
        case DIJUN_AUDIO_ROUTE_BACK_MIC:    return "record voice speaker mic";
        default:                            return "record voice handset mic";
        }
    }
    switch (route_id) {
    case DIJUN_AUDIO_ROUTE_BACK_MIC:    return "record camcorder";
    case DIJUN_AUDIO_ROUTE_HEADSET_MIC: return "record primary wired headset mic";
    case DIJUN_AUDIO_ROUTE_USB_MIC:     return "record primary usb headset mic";
    case DIJUN_AUDIO_ROUTE_BT_SCO_MIC:  return "record primary bluetooth sco headset in";
    default:                            return "record primary handset mic";
    }
}

static const char *out_route_to_dev_path(uint32_t route_id) {
    switch (route_id) {
    case DIJUN_AUDIO_ROUTE_EARPIECE:      return "earpiece";
    case DIJUN_AUDIO_ROUTE_WIRED_HEADSET: return "wired headset";
    case DIJUN_AUDIO_ROUTE_WIRED_HEADPHN: return "wired headphone";
    case DIJUN_AUDIO_ROUTE_USB_HEADSET:   return "usb headset";
    case DIJUN_AUDIO_ROUTE_BT_SCO:        return "bluetooth sco out";
    case DIJUN_AUDIO_ROUTE_BT_A2DP:       return "bluetooth a2dp out";
    case DIJUN_AUDIO_ROUTE_DP_AUX:        return "hdmi out";
    default:                              return "speaker";
    }
}

static const char *in_route_to_dev_path(uint32_t route_id) {
    switch (route_id) {
    case DIJUN_AUDIO_ROUTE_BACK_MIC:    return "speaker mic";
    case DIJUN_AUDIO_ROUTE_HEADSET_MIC: return "wired headset mic";
    case DIJUN_AUDIO_ROUTE_USB_MIC:     return "usb headset mic";
    case DIJUN_AUDIO_ROUTE_BT_SCO_MIC:  return "bluetooth sco headset in";
    default:                            return "handset mic";
    }
}

static const char *out_route_to_voice_dev_path(uint32_t route_id) {
    if (route_id == DIJUN_AUDIO_ROUTE_SPEAKER) {
        return "speaker-voice";
    }
    switch (route_id) {
    case DIJUN_AUDIO_ROUTE_EARPIECE:      return "earpiece";
    case DIJUN_AUDIO_ROUTE_WIRED_HEADSET: return "wired headset";
    case DIJUN_AUDIO_ROUTE_WIRED_HEADPHN: return "wired headphone";
    case DIJUN_AUDIO_ROUTE_USB_HEADSET:   return "usb headset";
    case DIJUN_AUDIO_ROUTE_BT_SCO:        return "bluetooth sco out";
    default:                              return "speaker-voice";
    }
}

static bool xr_audio_rate_supported(uint32_t sr, bool allow_hires_usb) {
    switch (sr) {
    case 8000u:
    case 16000u:
    case 24000u:
    case 32000u:
    case 44100u:
    case 48000u:
        return true;
    case 88200u:
    case 96000u:
    case 176400u:
    case 192000u:
    case 352800u:
    case 384000u:
        return allow_hires_usb;
    default:
        return false;
    }
}

/* libbinder_ndk dynamic C proxy for android.hardware.audio.core.{IModule,ITelephony} */
typedef struct AIBinder AIBinder;
typedef struct AIBinder_Class AIBinder_Class;
typedef struct AParcel AParcel;
typedef struct AStatus AStatus;
typedef int32_t xr_binder_status_t;

enum {
    XR_IMODULE_TX_GET_TELEPHONY          = 2,
    XR_IMODULE_TX_GET_AUDIO_PORT_CONFIGS = 10,
    XR_IMODULE_TX_GET_AUDIO_PORTS        = 11,
    XR_IMODULE_TX_SET_AUDIO_PATCH        = 17,
    XR_IMODULE_TX_SET_AUDIO_PORT_CONFIG  = 18,
    XR_IMODULE_TX_RESET_AUDIO_PATCH      = 19,
    XR_IMODULE_TX_SET_MIC_MUTE           = 26,
    XR_IMODULE_TX_UPDATE_AUDIO_MODE      = 28,

    XR_ITELEPHONY_TX_SWITCH_AUDIO_MODE   = 2,
    XR_ITELEPHONY_TX_SET_TELECOM_CONFIG  = 3,

    XR_AIDL_DEV_IN_TELEPHONY_RX          = 12,
    XR_AIDL_DEV_OUT_BT_SCO               = 133,
    XR_AIDL_DEV_OUT_WIRED_HEADPHONE      = 136,
    XR_AIDL_DEV_OUT_WIRED_HEADSET        = 137,
    XR_AIDL_DEV_OUT_SPEAKER              = 140,
    XR_AIDL_DEV_OUT_EARPIECE             = 141,
    XR_AIDL_DEV_OUT_USB_HEADSET          = 145,
};

typedef bool (*xr_parcel_str_alloc_fn)(void *stringData, int32_t length, char **buffer);

struct xr_bndk_syms {
    bool ok;
    void *(*checkService)(const char *instance);
    AIBinder_Class *(*classDefine)(const char *desc, void *(*onCreate)(void *),
                                   void (*onDestroy)(void *),
                                   xr_binder_status_t (*onTx)(AIBinder *, uint32_t, const AParcel *, AParcel *));
    bool (*associateClass)(AIBinder *binder, const AIBinder_Class *clazz);
    bool (*isAlive)(const AIBinder *binder);
    void (*decStrong)(AIBinder *binder);
    xr_binder_status_t (*prepareTx)(AIBinder *binder, AParcel **in);
    xr_binder_status_t (*transact)(AIBinder *binder, uint32_t code, AParcel **in, AParcel **out, uint32_t flags);
    void (*parcelDelete)(AParcel *p);
    int32_t (*getDataPos)(const AParcel *p);
    xr_binder_status_t (*setDataPos)(const AParcel *p, int32_t pos);
    xr_binder_status_t (*writeInt32)(AParcel *p, int32_t v);
    xr_binder_status_t (*writeFloat)(AParcel *p, float v);
    xr_binder_status_t (*writeBool)(AParcel *p, bool v);
    xr_binder_status_t (*readInt32)(const AParcel *p, int32_t *v);
    xr_binder_status_t (*readBool)(const AParcel *p, bool *v);
    xr_binder_status_t (*readString)(const AParcel *p, void *strData, xr_parcel_str_alloc_fn alloc);
    xr_binder_status_t (*readStrongBinder)(const AParcel *p, AIBinder **v);
    xr_binder_status_t (*readStatusHeader)(const AParcel *p, AStatus **st);
    bool (*statusIsOk)(const AStatus *st);
    void (*statusDelete)(AStatus *st);
};

static void *xr_bndk_on_create(void *args) { (void)args; return (void *)(uintptr_t)1; }
static void  xr_bndk_on_destroy(void *ud)  { (void)ud; }
static xr_binder_status_t xr_bndk_on_tx(AIBinder *b, uint32_t c, const AParcel *in, AParcel *out) {
    (void)b; (void)c; (void)in; (void)out; return -74;
}

struct xr_str_scratch {
    char  buf[128];
    char *heap_buf;
};

static bool xr_bndk_str_alloc(void *stringData, int32_t length, char **buffer) {
    struct xr_str_scratch *sc = (struct xr_str_scratch *)stringData;
    if (!sc || !buffer) return false;
    if (length < 0) {
        sc->buf[0] = '\0';
        *buffer = NULL;
        return true;
    }
    if ((size_t)length < sizeof(sc->buf)) {
        *buffer = sc->buf;
        return true;
    }
    sc->heap_buf = (char *)malloc((size_t)length);
    if (!sc->heap_buf) return false;
    *buffer = sc->heap_buf;
    return true;
}

static bool xr_bndk_load_syms(struct xr_audio_ctx *ctx, struct xr_bndk_syms *s) {
    memset(s, 0, sizeof(*s));
    if (!ctx || ctx->mock_mode) return false;
    if (!ctx->dl_binder_ndk) {
        const char *so_path = getenv("DIJUN_BINDER_NDK_PATH");
        ctx->dl_binder_ndk = dlopen((so_path && so_path[0]) ? so_path : "libbinder_ndk.so",
                                    RTLD_NOW | RTLD_LOCAL);
    }
    void *h = ctx->dl_binder_ndk;
    if (!h) return false;
#define BSYM(fld, name) do { s->fld = (__typeof__(s->fld))dlsym(h, name); if (!s->fld) return false; } while (0)
    BSYM(checkService,     "AServiceManager_checkService");
    BSYM(classDefine,      "AIBinder_Class_define");
    BSYM(associateClass,   "AIBinder_associateClass");
    BSYM(isAlive,          "AIBinder_isAlive");
    BSYM(decStrong,        "AIBinder_decStrong");
    BSYM(prepareTx,        "AIBinder_prepareTransaction");
    BSYM(transact,         "AIBinder_transact");
    BSYM(parcelDelete,     "AParcel_delete");
    BSYM(getDataPos,       "AParcel_getDataPosition");
    BSYM(setDataPos,       "AParcel_setDataPosition");
    BSYM(writeInt32,       "AParcel_writeInt32");
    BSYM(writeFloat,       "AParcel_writeFloat");
    BSYM(writeBool,        "AParcel_writeBool");
    BSYM(readInt32,        "AParcel_readInt32");
    BSYM(readStrongBinder, "AParcel_readStrongBinder");
    BSYM(readStatusHeader, "AParcel_readStatusHeader");
    BSYM(statusIsOk,       "AStatus_isOk");
    BSYM(statusDelete,     "AStatus_delete");
#undef BSYM
    s->readBool   = (__typeof__(s->readBool))dlsym(h, "AParcel_readBool");
    s->readString = (__typeof__(s->readString))dlsym(h, "AParcel_readString");
    if (!ctx->fn_chk_svc) ctx->fn_chk_svc = s->checkService;
    s->ok = true;
    return true;
}

static int xr_bndk_read_bool_compat(const struct xr_bndk_syms *s, const AParcel *p, bool *out_v) {
    if (s->readBool) {
        return s->readBool(p, out_v) == 0 ? 0 : -1;
    }
    int32_t raw = 0;
    if (s->readInt32(p, &raw) != 0) return -1;
    *out_v = (raw != 0);
    return 0;
}

static int xr_bndk_skip_string(const struct xr_bndk_syms *s, const AParcel *p, char *out_small, size_t out_cap) {
    if (out_small && out_cap > 0) out_small[0] = '\0';
    if (s->readString) {
        struct xr_str_scratch sc;
        memset(&sc, 0, sizeof(sc));
        int32_t save_pos = s->getDataPos(p);
        if (s->readString(p, &sc, xr_bndk_str_alloc) == 0) {
            const char *src = sc.heap_buf ? sc.heap_buf : sc.buf;
            sc.buf[sizeof(sc.buf) - 1u] = '\0';
            if (out_small && out_cap > 0) {
                snprintf(out_small, out_cap, "%s", src);
            }
            free(sc.heap_buf);
            return 0;
        }
        free(sc.heap_buf);
        (void)s->setDataPos(p, save_pos);
    }
    int32_t u16_len = -1;
    if (s->readInt32(p, &u16_len) != 0) return -1;
    if (u16_len < 0) return 0;
    if (u16_len > 4096) return -1;
    int32_t byte_adv = (((u16_len + 1) * 2) + 3) & ~3;
    int32_t cur = s->getDataPos(p);
    return s->setDataPos(p, cur + byte_adv) == 0 ? 0 : -1;
}

static int xr_bndk_skip_opt_parcelable(const struct xr_bndk_syms *s, const AParcel *p) {
    int32_t present = 0;
    if (s->readInt32(p, &present) != 0) return -1;
    if (!present) return 0;
    int32_t pos = s->getDataPos(p), sz = 0;
    if (s->readInt32(p, &sz) != 0 || sz < 4) return -1;
    return s->setDataPos(p, pos + sz) == 0 ? 0 : -1;
}

static int xr_bndk_skip_parcelable_array(const struct xr_bndk_syms *s, const AParcel *p) {
    int32_t count = 0;
    if (s->readInt32(p, &count) != 0) return -1;
    if (count <= 0) return 0;
    if (count > 256) return -1;
    for (int32_t i = 0; i < count; i++) {
        if (xr_bndk_skip_opt_parcelable(s, p) != 0) return -1;
    }
    return 0;
}

static int xr_bndk_skip_opt_union2(const struct xr_bndk_syms *s, const AParcel *p) {
    int32_t present = 0, tag = 0, val = 0;
    if (s->readInt32(p, &present) != 0) return -1;
    if (!present) return 0;
    if (s->readInt32(p, &tag) != 0 || s->readInt32(p, &val) != 0) return -1;
    return 0;
}

static void xr_bndk_record_dev_cfg(struct xr_audio_ctx *ctx, int32_t dev_type,
                                   const char *conn_str, int32_t cfg_id) {
    if (cfg_id <= 0) return;
    if (dev_type == XR_AIDL_DEV_IN_TELEPHONY_RX) {
        ctx->cfg_tel_rx = cfg_id;
    } else if (dev_type == XR_AIDL_DEV_OUT_EARPIECE) {
        ctx->cfg_earpiece = cfg_id;
    } else if (dev_type == XR_AIDL_DEV_OUT_SPEAKER) {
        ctx->cfg_speaker = cfg_id;
    } else if (dev_type == XR_AIDL_DEV_OUT_WIRED_HEADPHONE) {
        ctx->cfg_wired_hp = cfg_id;
    } else if (dev_type == XR_AIDL_DEV_OUT_WIRED_HEADSET || dev_type == 135) {
        if (conn_str && strstr(conn_str, "usb") != NULL) {
            ctx->cfg_usb_hs = cfg_id;
        } else {
            ctx->cfg_wired_hs = cfg_id;
        }
    } else if (dev_type == XR_AIDL_DEV_OUT_USB_HEADSET) {
        ctx->cfg_usb_hs = cfg_id;
    } else if (dev_type == XR_AIDL_DEV_OUT_BT_SCO) {
        ctx->cfg_bt_sco = cfg_id;
    }
}

static int32_t xr_bndk_create_port_config_for_port(struct xr_audio_ctx *ctx,
                                                   const struct xr_bndk_syms *s,
                                                   int32_t port_id) {
    AIBinder *mod = (AIBinder *)ctx->bndk_module;
    if (!mod || port_id <= 0) return 0;

    int32_t sug_words[128];
    int32_t sug_word_cnt = 0;

    for (int step = 1; step <= 2; step++) {
        AParcel *in = NULL, *out = NULL;
        AStatus *st = NULL;
        if (s->prepareTx(mod, &in) != 0) return 0;
        s->writeInt32(in, 1);
        if (step == 1) {
            s->writeInt32(in, 44);
            s->writeInt32(in, 0);
            s->writeInt32(in, port_id);
            s->writeInt32(in, 0);
            s->writeInt32(in, 0);
            s->writeInt32(in, 0);
            s->writeInt32(in, 0);
            s->writeInt32(in, 0);
            s->writeInt32(in, 1);
            s->writeInt32(in, 0);
            s->writeInt32(in, 0);
        } else {
            for (int32_t w = 0; w < sug_word_cnt; w++) {
                s->writeInt32(in, sug_words[w]);
            }
        }

        if (s->transact(mod, XR_IMODULE_TX_SET_AUDIO_PORT_CONFIG, &in, &out, 0) != 0) {
            if (out) s->parcelDelete(out);
            return 0;
        }

        bool applied = false;
        int32_t assigned_id = 0;
        sug_word_cnt = 0;

        if (out && s->readStatusHeader(out, &st) == 0 && st && s->statusIsOk(st) &&
            xr_bndk_read_bool_compat(s, out, &applied) == 0) {
            int32_t sug_nn = 0;
            if (s->readInt32(out, &sug_nn) == 0 && sug_nn != 0) {
                int32_t sug_start = s->getDataPos(out);
                int32_t sug_sz = 0;
                if (s->readInt32(out, &sug_sz) == 0 && sug_sz >= 12 && (sug_sz % 4) == 0) {
                    if (applied) {
                        (void)s->readInt32(out, &assigned_id);
                    } else if (step == 1 && (sug_sz / 4) <= (int32_t)(sizeof(sug_words) / sizeof(sug_words[0]))) {
                        sug_word_cnt = sug_sz / 4;
                        sug_words[0] = sug_sz;
                        bool read_ok = true;
                        for (int32_t w = 1; w < sug_word_cnt; w++) {
                            if (s->readInt32(out, &sug_words[w]) != 0) {
                                read_ok = false;
                                break;
                            }
                        }
                        if (!read_ok) sug_word_cnt = 0;
                        if (sug_word_cnt >= 3) {
                            sug_words[1] = 0;
                            sug_words[2] = port_id;
                        }
                    }
                }
                (void)s->setDataPos(out, sug_start + (sug_sz > 0 ? sug_sz : 0));
            }
        }
        if (st) s->statusDelete(st);
        if (out) s->parcelDelete(out);

        if (applied && assigned_id > 0) {
            bridge_diag_logf("bndk setAudioPortConfig ok step=%d port_id=%d cfg_id=%d",
                             step, port_id, assigned_id);
            return assigned_id;
        }
        if (sug_word_cnt <= 0) break;
    }
    bridge_diag_logf("bndk setAudioPortConfig failed port_id=%d", port_id);
    return 0;
}

static int xr_bndk_discover_ports(struct xr_audio_ctx *ctx, const struct xr_bndk_syms *s) {
    AIBinder *mod = (AIBinder *)ctx->bndk_module;
    if (!mod) return -ENODEV;
    AParcel *in = NULL, *out = NULL;
    AStatus *st = NULL;
    if (s->prepareTx(mod, &in) != 0) return -EIO;
    if (s->transact(mod, XR_IMODULE_TX_GET_AUDIO_PORT_CONFIGS, &in, &out, 0) != 0) {
        if (out) s->parcelDelete(out);
        return -EIO;
    }
    int rc = -EPROTO;
    int32_t n = 0;
    if (out && s->readStatusHeader(out, &st) == 0 && st && s->statusIsOk(st) &&
        s->readInt32(out, &n) == 0 && n >= 0) {
        rc = 0;
        for (int32_t i = 0; i < n; i++) {
            int32_t nn = 0;
            if (s->readInt32(out, &nn) != 0) { rc = -EPROTO; break; }
            if (!nn) continue;
            int32_t cfg_start = s->getDataPos(out), cfg_sz = 0, cfg_id = 0, port_id = 0;
            if (s->readInt32(out, &cfg_sz) != 0 || cfg_sz < 12) { rc = -EPROTO; break; }
            int32_t cfg_end = cfg_start + cfg_sz;
            if (s->readInt32(out, &cfg_id) == 0 && s->readInt32(out, &port_id) == 0 &&
                xr_bndk_skip_opt_parcelable(s, out) == 0 &&
                xr_bndk_skip_opt_union2(s, out) == 0 &&
                xr_bndk_skip_opt_parcelable(s, out) == 0 &&
                xr_bndk_skip_opt_parcelable(s, out) == 0 &&
                xr_bndk_skip_opt_union2(s, out) == 0) {
                int32_t ext_nn = 0, ext_tag = 0;
                if (s->readInt32(out, &ext_nn) == 0 && ext_nn != 0 &&
                    s->readInt32(out, &ext_tag) == 0 && ext_tag == 1) {
                    int32_t de_nn = 0, de_sz = 0, dev_nn = 0, dev_sz = 0, dd_nn = 0, dd_sz = 0, dev_type = 0;
                    char conn_str[32] = {0};
                    if (s->readInt32(out, &de_nn) == 0 && de_nn && s->readInt32(out, &de_sz) == 0 &&
                        s->readInt32(out, &dev_nn) == 0 && dev_nn && s->readInt32(out, &dev_sz) == 0 &&
                        s->readInt32(out, &dd_nn) == 0 && dd_nn && s->readInt32(out, &dd_sz) == 0 &&
                        s->readInt32(out, &dev_type) == 0) {
                        if (dd_sz > 8) {
                            (void)xr_bndk_skip_string(s, out, conn_str, sizeof(conn_str));
                        }
                        xr_bndk_record_dev_cfg(ctx, dev_type, conn_str, cfg_id);
                    }
                }
            }
            (void)s->setDataPos(out, cfg_end);
        }
    }
    if (st) s->statusDelete(st);
    if (out) s->parcelDelete(out);

    if (ctx->cfg_tel_rx <= 0 || ctx->cfg_earpiece <= 0 || ctx->cfg_speaker <= 0) {
        AParcel *pin = NULL, *pout = NULL;
        AStatus *pst = NULL;
        struct {
            int32_t port_id;
            int32_t dev_type;
            char    conn[32];
        } found_ports[16];
        size_t found_cnt = 0;

        if (s->prepareTx(mod, &pin) == 0 &&
            s->transact(mod, XR_IMODULE_TX_GET_AUDIO_PORTS, &pin, &pout, 0) == 0) {
            int32_t pn = 0;
            if (pout && s->readStatusHeader(pout, &pst) == 0 && pst && s->statusIsOk(pst) &&
                s->readInt32(pout, &pn) == 0 && pn >= 0) {
                for (int32_t i = 0; i < pn; i++) {
                    int32_t nn = 0;
                    if (s->readInt32(pout, &nn) != 0) break;
                    if (!nn) continue;
                    int32_t p_start = s->getDataPos(pout), p_sz = 0, p_id = 0;
                    if (s->readInt32(pout, &p_sz) != 0 || p_sz < 8) break;
                    int32_t p_end = p_start + p_sz;
                    if (s->readInt32(pout, &p_id) == 0 &&
                        xr_bndk_skip_string(s, pout, NULL, 0) == 0 &&
                        xr_bndk_skip_parcelable_array(s, pout) == 0 &&
                        xr_bndk_skip_opt_union2(s, pout) == 0 &&
                        xr_bndk_skip_parcelable_array(s, pout) == 0 &&
                        xr_bndk_skip_parcelable_array(s, pout) == 0) {
                        int32_t ext_nn = 0, ext_tag = 0;
                        if (s->readInt32(pout, &ext_nn) == 0 && ext_nn != 0 &&
                            s->readInt32(pout, &ext_tag) == 0 && ext_tag == 1) {
                            int32_t de_nn = 0, de_sz = 0, dev_nn = 0, dev_sz = 0, dd_nn = 0, dd_sz = 0, dev_type = 0;
                            char conn_str[32] = {0};
                            if (s->readInt32(pout, &de_nn) == 0 && de_nn && s->readInt32(pout, &de_sz) == 0 &&
                                s->readInt32(pout, &dev_nn) == 0 && dev_nn && s->readInt32(pout, &dev_sz) == 0 &&
                                s->readInt32(pout, &dd_nn) == 0 && dd_nn && s->readInt32(pout, &dd_sz) == 0 &&
                                s->readInt32(pout, &dev_type) == 0) {
                                if (dd_sz > 8) {
                                    (void)xr_bndk_skip_string(s, pout, conn_str, sizeof(conn_str));
                                }
                                if (found_cnt < (sizeof(found_ports) / sizeof(found_ports[0])) &&
                                    (dev_type == XR_AIDL_DEV_IN_TELEPHONY_RX ||
                                     dev_type == XR_AIDL_DEV_OUT_EARPIECE ||
                                     dev_type == XR_AIDL_DEV_OUT_SPEAKER ||
                                     dev_type == XR_AIDL_DEV_OUT_WIRED_HEADSET ||
                                     dev_type == XR_AIDL_DEV_OUT_WIRED_HEADPHONE ||
                                     dev_type == XR_AIDL_DEV_OUT_USB_HEADSET ||
                                     dev_type == XR_AIDL_DEV_OUT_BT_SCO)) {
                                    found_ports[found_cnt].port_id = p_id;
                                    found_ports[found_cnt].dev_type = dev_type;
                                    snprintf(found_ports[found_cnt].conn, sizeof(found_ports[found_cnt].conn),
                                             "%s", conn_str);
                                    found_cnt++;
                                }
                            }
                        }
                    }
                    (void)s->setDataPos(pout, p_end);
                }
            }
        }
        if (pst) s->statusDelete(pst);
        if (pout) s->parcelDelete(pout);

        for (size_t i = 0; i < found_cnt; i++) {
            int32_t dt = found_ports[i].dev_type;
            bool need = false;
            if (dt == XR_AIDL_DEV_IN_TELEPHONY_RX && ctx->cfg_tel_rx <= 0) need = true;
            else if (dt == XR_AIDL_DEV_OUT_EARPIECE && ctx->cfg_earpiece <= 0) need = true;
            else if (dt == XR_AIDL_DEV_OUT_SPEAKER && ctx->cfg_speaker <= 0) need = true;
            else if (dt == XR_AIDL_DEV_OUT_WIRED_HEADPHONE && ctx->cfg_wired_hp <= 0) need = true;
            else if (dt == XR_AIDL_DEV_OUT_WIRED_HEADSET) {
                if (strstr(found_ports[i].conn, "usb") != NULL) need = (ctx->cfg_usb_hs <= 0);
                else need = (ctx->cfg_wired_hs <= 0);
            } else if (dt == XR_AIDL_DEV_OUT_USB_HEADSET && ctx->cfg_usb_hs <= 0) need = true;
            else if (dt == XR_AIDL_DEV_OUT_BT_SCO && ctx->cfg_bt_sco <= 0) need = true;

            if (need) {
                int32_t new_cfg = xr_bndk_create_port_config_for_port(ctx, s, found_ports[i].port_id);
                if (new_cfg > 0) {
                    xr_bndk_record_dev_cfg(ctx, dt, found_ports[i].conn, new_cfg);
                }
            }
        }
    }
    return rc;
}

static void xr_bndk_release(struct xr_audio_ctx *ctx) {
    if (!ctx) return;
    struct xr_bndk_syms s;
    if (xr_bndk_load_syms(ctx, &s)) {
        if (ctx->bndk_telephony) s.decStrong((AIBinder *)ctx->bndk_telephony);
        if (ctx->bndk_module)    s.decStrong((AIBinder *)ctx->bndk_module);
    }
    ctx->bndk_telephony = NULL;
    ctx->bndk_module = NULL;
    ctx->cfg_tel_rx = 0;
    ctx->cfg_earpiece = 0;
    ctx->cfg_speaker = 0;
    ctx->cfg_wired_hs = 0;
    ctx->cfg_wired_hp = 0;
    ctx->cfg_usb_hs = 0;
    ctx->cfg_bt_sco = 0;
    ctx->active_tel_patch_id = 0;
}

static bool xr_bndk_ensure_ready(struct xr_audio_ctx *ctx) {
    struct xr_bndk_syms s;
    if (!xr_bndk_load_syms(ctx, &s)) return false;
    if (ctx->bndk_module && ctx->bndk_telephony) {
        if (s.isAlive((AIBinder *)ctx->bndk_module) && s.isAlive((AIBinder *)ctx->bndk_telephony)) {
            if (ctx->cfg_tel_rx <= 0 || ctx->cfg_earpiece <= 0 || ctx->cfg_speaker <= 0) {
                (void)xr_bndk_discover_ports(ctx, &s);
            }
            return true;
        }
        xr_bndk_release(ctx);
        ctx->bndk_attempted = false;
    }
    if (ctx->bndk_attempted && !ctx->bndk_module) return false;
    ctx->bndk_attempted = true;

    if (!ctx->bndk_cls_module) {
        ctx->bndk_cls_module = s.classDefine("android.hardware.audio.core.IModule",
                                             xr_bndk_on_create, xr_bndk_on_destroy, xr_bndk_on_tx);
    }
    if (!ctx->bndk_cls_telephony) {
        ctx->bndk_cls_telephony = s.classDefine("android.hardware.audio.core.ITelephony",
                                                xr_bndk_on_create, xr_bndk_on_destroy, xr_bndk_on_tx);
    }
    if (!ctx->bndk_cls_module || !ctx->bndk_cls_telephony) return false;

    AIBinder *mod = (AIBinder *)s.checkService("android.hardware.audio.core.IModule/default");
    if (!mod) return false;
    if (!s.associateClass(mod, (const AIBinder_Class *)ctx->bndk_cls_module)) {
        s.decStrong(mod);
        return false;
    }
    ctx->bndk_module = mod;

    AParcel *in = NULL, *out = NULL;
    AStatus *st = NULL;
    AIBinder *tel = NULL;
    if (s.prepareTx(mod, &in) == 0 && s.transact(mod, XR_IMODULE_TX_GET_TELEPHONY, &in, &out, 0) == 0 &&
        out && s.readStatusHeader(out, &st) == 0 && st && s.statusIsOk(st)) {
        (void)s.readStrongBinder(out, &tel);
    }
    if (st) s.statusDelete(st);
    if (out) s.parcelDelete(out);
    if (!tel || !s.associateClass(tel, (const AIBinder_Class *)ctx->bndk_cls_telephony)) {
        if (tel) s.decStrong(tel);
        xr_bndk_release(ctx);
        return false;
    }
    ctx->bndk_telephony = tel;
    /* (DEF-16): NEVER set smartpa_protected=true merely from IModule/default Binder
     * presence! Hardware Halo DSP state must be verified via ALSA card 0 CS35L43 kcontrols. */
    (void)xr_bndk_discover_ports(ctx, &s);
    bridge_diag_logf("bndk ready module=1 tel=1 cfg_tel_rx=%d cfg_ear=%d cfg_spk=%d cfg_hs=%d",
                     ctx->cfg_tel_rx, ctx->cfg_earpiece, ctx->cfg_speaker, ctx->cfg_wired_hs);
    return true;
}

static int32_t xr_bndk_resolve_sink_cfg(const struct xr_audio_ctx *ctx, uint32_t route_id) {
    switch (route_id) {
    case DIJUN_AUDIO_ROUTE_EARPIECE:      return ctx->cfg_earpiece;
    case DIJUN_AUDIO_ROUTE_SPEAKER:       return ctx->cfg_speaker;
    case DIJUN_AUDIO_ROUTE_WIRED_HEADSET: return ctx->cfg_wired_hs > 0 ? ctx->cfg_wired_hs : ctx->cfg_wired_hp;
    case DIJUN_AUDIO_ROUTE_WIRED_HEADPHN: return ctx->cfg_wired_hp > 0 ? ctx->cfg_wired_hp : ctx->cfg_wired_hs;
    case DIJUN_AUDIO_ROUTE_USB_HEADSET:   return ctx->cfg_usb_hs > 0 ? ctx->cfg_usb_hs : ctx->cfg_wired_hs;
    case DIJUN_AUDIO_ROUTE_BT_SCO:        return ctx->cfg_bt_sco;
    default:                              return ctx->cfg_speaker;
    }
}

static int xr_bndk_set_telephony_patch(struct xr_audio_ctx *ctx, uint32_t route_id) {
    if (!ctx || !ctx->bndk_module) return -ENODEV;
    struct xr_bndk_syms s;
    if (!xr_bndk_load_syms(ctx, &s)) return -ENODEV;
    int32_t sink_cfg = xr_bndk_resolve_sink_cfg(ctx, route_id);
    if (ctx->cfg_tel_rx <= 0 || sink_cfg <= 0) {
        (void)xr_bndk_discover_ports(ctx, &s);
        sink_cfg = xr_bndk_resolve_sink_cfg(ctx, route_id);
    }
    if (ctx->cfg_tel_rx <= 0 || sink_cfg <= 0) {
        bridge_diag_logf("bndk setAudioPatch missing port cfg route=%u tel_rx=%d sink=%d",
                         route_id, ctx->cfg_tel_rx, sink_cfg);
        return -ENOENT;
    }
    AParcel *in = NULL, *out = NULL;
    AStatus *st = NULL;
    if (s.prepareTx((AIBinder *)ctx->bndk_module, &in) != 0) return -EIO;
    s.writeInt32(in, 1);
    s.writeInt32(in, 36);
    s.writeInt32(in, ctx->active_tel_patch_id);
    s.writeInt32(in, 1);
    s.writeInt32(in, ctx->cfg_tel_rx);
    s.writeInt32(in, 1);
    s.writeInt32(in, sink_cfg);
    s.writeInt32(in, 0);
    s.writeInt32(in, 0);
    int rc = (s.transact((AIBinder *)ctx->bndk_module, XR_IMODULE_TX_SET_AUDIO_PATCH, &in, &out, 0) == 0) ? 0 : -EIO;
    if (rc == 0 && out && s.readStatusHeader(out, &st) == 0 && st && s.statusIsOk(st)) {
        int32_t nn = 0, psz = 0, new_id = 0;
        if (s.readInt32(out, &nn) == 0 && nn && s.readInt32(out, &psz) == 0 &&
            s.readInt32(out, &new_id) == 0 && new_id > 0) {
            ctx->active_tel_patch_id = new_id;
        } else {
            rc = -EPROTO;
        }
    } else {
        rc = -EPROTO;
    }
    if (st) s.statusDelete(st);
    if (out) s.parcelDelete(out);
    bridge_diag_logf("bndk setAudioPatch route=%u sink_cfg=%d patch_id=%d rc=%d",
                     route_id, sink_cfg, ctx->active_tel_patch_id, rc);
    return rc;
}

static int xr_bndk_reset_telephony_patch(struct xr_audio_ctx *ctx) {
    if (!ctx || !ctx->bndk_module || ctx->active_tel_patch_id <= 0) return 0;
    struct xr_bndk_syms s;
    if (!xr_bndk_load_syms(ctx, &s)) return -ENODEV;
    AParcel *in = NULL, *out = NULL;
    AStatus *st = NULL;
    if (s.prepareTx((AIBinder *)ctx->bndk_module, &in) != 0) return -EIO;
    s.writeInt32(in, ctx->active_tel_patch_id);
    int rc = (s.transact((AIBinder *)ctx->bndk_module, XR_IMODULE_TX_RESET_AUDIO_PATCH, &in, &out, 0) == 0 &&
              out && s.readStatusHeader(out, &st) == 0 && st && s.statusIsOk(st)) ? 0 : -EIO;
    ctx->active_tel_patch_id = 0;
    if (st) s.statusDelete(st);
    if (out) s.parcelDelete(out);
    return rc;
}

static int xr_bndk_switch_audio_mode(struct xr_audio_ctx *ctx, int32_t mode) {
    if (!ctx || !ctx->bndk_module || !ctx->bndk_telephony) return -ENODEV;
    struct xr_bndk_syms s;
    if (!xr_bndk_load_syms(ctx, &s)) return -ENODEV;
    AParcel *in1 = NULL, *out1 = NULL;
    AStatus *st1 = NULL;
    int rc1 = -EIO;
    if (s.prepareTx((AIBinder *)ctx->bndk_module, &in1) == 0) {
        s.writeInt32(in1, mode);
        if (s.transact((AIBinder *)ctx->bndk_module, XR_IMODULE_TX_UPDATE_AUDIO_MODE, &in1, &out1, 0) == 0 &&
            out1 && s.readStatusHeader(out1, &st1) == 0 && st1 && s.statusIsOk(st1)) {
            rc1 = 0;
        }
    }
    if (st1) s.statusDelete(st1);
    if (out1) s.parcelDelete(out1);

    AParcel *in2 = NULL, *out2 = NULL;
    AStatus *st2 = NULL;
    int rc2 = -EIO;
    if (s.prepareTx((AIBinder *)ctx->bndk_telephony, &in2) == 0) {
        s.writeInt32(in2, mode);
        if (s.transact((AIBinder *)ctx->bndk_telephony, XR_ITELEPHONY_TX_SWITCH_AUDIO_MODE, &in2, &out2, 0) == 0 &&
            out2 && s.readStatusHeader(out2, &st2) == 0 && st2 && s.statusIsOk(st2)) {
            rc2 = 0;
        }
    }
    if (st2) s.statusDelete(st2);
    if (out2) s.parcelDelete(out2);
    bridge_diag_logf("bndk switchAudioMode mode=%d mod_rc=%d tel_rc=%d", mode, rc1, rc2);
    return (rc2 == 0) ? 0 : rc2;
}

static int xr_bndk_set_voice_volume(struct xr_audio_ctx *ctx, float vol) {
    if (!ctx || !ctx->bndk_telephony) return -ENODEV;
    struct xr_bndk_syms s;
    if (!xr_bndk_load_syms(ctx, &s)) return -ENODEV;
    if (vol < 0.0f) vol = 0.0f;
    if (vol > 1.0f) vol = 1.0f;
    AParcel *in = NULL, *out = NULL;
    AStatus *st = NULL;
    if (s.prepareTx((AIBinder *)ctx->bndk_telephony, &in) != 0) return -EIO;
    s.writeInt32(in, 1);
    s.writeInt32(in, 24);
    s.writeInt32(in, 1);
    s.writeInt32(in, 8);
    s.writeFloat(in, vol);
    s.writeInt32(in, 0);
    s.writeInt32(in, 0);
    int rc = (s.transact((AIBinder *)ctx->bndk_telephony, XR_ITELEPHONY_TX_SET_TELECOM_CONFIG, &in, &out, 0) == 0 &&
              out && s.readStatusHeader(out, &st) == 0 && st && s.statusIsOk(st)) ? 0 : -EIO;
    if (st) s.statusDelete(st);
    if (out) s.parcelDelete(out);
    return rc;
}

static int xr_bndk_set_mic_mute(struct xr_audio_ctx *ctx, bool muted) {
    if (!ctx || !ctx->bndk_module) return -ENODEV;
    struct xr_bndk_syms s;
    if (!xr_bndk_load_syms(ctx, &s)) return -ENODEV;
    AParcel *in = NULL, *out = NULL;
    AStatus *st = NULL;
    if (s.prepareTx((AIBinder *)ctx->bndk_module, &in) != 0) return -EIO;
    s.writeBool(in, muted);
    int rc = (s.transact((AIBinder *)ctx->bndk_module, XR_IMODULE_TX_SET_MIC_MUTE, &in, &out, 0) == 0 &&
              out && s.readStatusHeader(out, &st) == 0 && st && s.statusIsOk(st)) ? 0 : -EIO;
    if (st) s.statusDelete(st);
    if (out) s.parcelDelete(out);
    return rc;
}

static int mixer_get_int(struct xr_audio_ctx *ctx, void *mixer, const char *name);
static void mixer_set_int_force(struct xr_audio_ctx *ctx, void *mixer, const char *name, int val);
static void mixer_set_enum(struct xr_audio_ctx *ctx, void *mixer, const char *name, const char *enum_str);
static void sync_persist_smartpa_calr_once(struct xr_audio_ctx *ctx, void *mixer);

static bool mixer_enum_equals(struct xr_audio_ctx *ctx, void *mixer,
                              const char *name, const char *expected1, const char *expected2) {
    if (!ctx || !mixer || !ctx->fn_mixer_get_ctl_by_name || !ctx->fn_mixer_ctl_get_value) {
        return false;
    }
    void *ctl = ctx->fn_mixer_get_ctl_by_name(mixer, name);
    if (!ctl) return false;
    int idx = ctx->fn_mixer_ctl_get_value(ctl, 0u);
    if (idx < 0) return false;
    if (ctx->fn_mixer_ctl_get_enum_string) {
        const char *es = ctx->fn_mixer_ctl_get_enum_string(ctl, (unsigned int)idx);
        if (!es) return false;
        if (expected1 && strcmp(es, expected1) == 0) return true;
        if (expected2 && strcmp(es, expected2) == 0) return true;
        return false;
    }
    return false;
}

bool xr_audio_eval_cs35l43_protection(const struct xr_cs35l43_dsp_probe *probe,
                                      char *reason_out, size_t reason_cap) {
    const char *reason = "OK_HALO_DSP_ACTIVE";
    bool ok = false;
    if (!probe) {
        reason = "FAIL_NULL_PROBE";
    } else if (probe->preload_b != 1 || probe->preload_t != 1) {
        reason = "FAIL_DSP1_PRELOAD_OFF";
    } else if (!probe->fw_prot_b || !probe->fw_prot_t) {
        reason = "FAIL_DSP1_FW_NOT_PROTECTION";
    } else if (probe->dsp_mode_b != 1 || probe->dsp_mode_t != 1) {
        /* cs35l43.c wm_adsp_dsp_mode_get: 0=stopped, 1=Play running, 2=Calib */
        reason = "FAIL_DSP1_NOT_RUNNING_PLAY";
    } else if (!probe->pcm_src_dsp_b || !probe->pcm_src_dsp_t) {
        reason = "FAIL_PCM_SOURCE_NOT_DSP";
    } else if (probe->live_calr_b <= 0 || probe->live_calr_t <= 0) {
        /* cs35l43.c wm_adsp_get_cal_r_get returns 0 when !cs_dsp.running or uncalibrated */
        reason = "FAIL_LIVE_CALR_ZERO";
    } else if (!probe->persist_calr_ok) {
        reason = "FAIL_PERSIST_CALR_INVALID";
    } else {
        ok = true;
    }
    if (reason_out && reason_cap > 0u) {
        snprintf(reason_out, reason_cap, "%s", reason);
    }
    return ok;
}

/* (DEF-16): Real ALSA card 0 CS35L43 Halo DSP bringup & hardware verification.
 * NEVER sets smartpa_protected=true merely from dlopen(libcrussp.so) or IModule/default Binder! */
static bool probe_and_verify_cs35l43_halo_dsp(struct xr_audio_ctx *ctx, void *mixer,
                                              bool attempt_activate) {
    if (!ctx) return false;
    if (ctx->mock_mode) {
        return ctx->dsp_hw_verified && ctx->smartpa_protected;
    }
    memset(&ctx->dsp_probe, 0, sizeof(ctx->dsp_probe));
    if (!mixer || !ctx->fn_mixer_get_ctl_by_name || !ctx->fn_mixer_ctl_get_value) {
        ctx->dsp_hw_verified = false;
        ctx->smartpa_protected = false;
        snprintf(ctx->smartpa_mode_reason, sizeof(ctx->smartpa_mode_reason), "FAIL_NO_MIXER");
        return false;
    }

    if (attempt_activate) {
        uint32_t cm = __atomic_load_n(&ctx->call_mode, __ATOMIC_ACQUIRE);
        const char *delta = (cm == DIJUN_AUDIO_MODE_IN_CALL) ? "voice" : "music";
        mixer_set_enum(ctx, mixer, "B DSP1 Firmware", "Protection");
        mixer_set_enum(ctx, mixer, "T DSP1 Firmware", "Protection");
        mixer_set_int_force(ctx, mixer, "B DSP1 Preload Switch", 1);
        mixer_set_int_force(ctx, mixer, "T DSP1 Preload Switch", 1);
        mixer_set_enum(ctx, mixer, "B Delta Select", delta);
        mixer_set_enum(ctx, mixer, "T Delta Select", delta);
        mixer_set_int_force(ctx, mixer, "B Boost Class-H Tracking Enable", 1);
        mixer_set_int_force(ctx, mixer, "T Boost Class-H Tracking Enable", 1);
        mixer_set_enum(ctx, mixer, "B PCM Source", "DSP");
        mixer_set_enum(ctx, mixer, "T PCM Source", "DSP");
        sync_persist_smartpa_calr_once(ctx, mixer);
    }

    ctx->dsp_probe.preload_b = mixer_get_int(ctx, mixer, "B DSP1 Preload Switch");
    ctx->dsp_probe.preload_t = mixer_get_int(ctx, mixer, "T DSP1 Preload Switch");
    ctx->dsp_probe.dsp_mode_b = mixer_get_int(ctx, mixer, "B DSP Mode");
    ctx->dsp_probe.dsp_mode_t = mixer_get_int(ctx, mixer, "T DSP Mode");
    ctx->dsp_probe.fw_prot_b = mixer_enum_equals(ctx, mixer, "B DSP1 Firmware", "Protection", NULL);
    ctx->dsp_probe.fw_prot_t = mixer_enum_equals(ctx, mixer, "T DSP1 Firmware", "Protection", NULL);
    ctx->dsp_probe.pcm_src_dsp_b = mixer_enum_equals(ctx, mixer, "B PCM Source", "DSP", "DSP FS2");
    ctx->dsp_probe.pcm_src_dsp_t = mixer_enum_equals(ctx, mixer, "T PCM Source", "DSP", "DSP FS2");
    /* baseline-R7 (cs35l43.c L357-432):
     *   - "B/T DSP Get CAL_R" reads Protect Lite "CAL_R" (calibration output reg; 0 in normal Play mode).
     *   - "B/T DSP Set CAL_R" GET returns 0 when !cs_dsp.running, else be32_to_cpu("CAL_R_INIT")
     *     from live CS35L43_ALG_ID_PROTECT_LITE XM memory (strictly > 0 iff Protect Lite DSP is running). */
    ctx->dsp_probe.calr_get_b = mixer_get_int(ctx, mixer, "B DSP Get CAL_R");
    ctx->dsp_probe.calr_get_t = mixer_get_int(ctx, mixer, "T DSP Get CAL_R");
    ctx->dsp_probe.calr_init_b = mixer_get_int(ctx, mixer, "B DSP Set CAL_R");
    ctx->dsp_probe.calr_init_t = mixer_get_int(ctx, mixer, "T DSP Set CAL_R");
    ctx->dsp_probe.live_calr_b = (ctx->dsp_probe.calr_get_b > 0)
                                     ? ctx->dsp_probe.calr_get_b
                                     : ((ctx->dsp_probe.calr_init_b > 0) ? ctx->dsp_probe.calr_init_b : 0);
    ctx->dsp_probe.live_calr_t = (ctx->dsp_probe.calr_get_t > 0)
                                     ? ctx->dsp_probe.calr_get_t
                                     : ((ctx->dsp_probe.calr_init_t > 0) ? ctx->dsp_probe.calr_init_t : 0);
    ctx->dsp_probe.persist_calr_ok = __atomic_load_n(&ctx->calr_valid, __ATOMIC_ACQUIRE);

    bool verified = xr_audio_eval_cs35l43_protection(&ctx->dsp_probe,
                                                     ctx->smartpa_mode_reason,
                                                     sizeof(ctx->smartpa_mode_reason));
    ctx->dsp_hw_verified = verified;
    ctx->smartpa_protected = verified;
    return verified;
}

static void refresh_smartpa_status(struct xr_audio_ctx *ctx) {
    if (!ctx || ctx->mock_mode) return;
    if (!ctx->fn_mixer_open || !ctx->fn_mixer_close || !ctx->fn_mixer_get_ctl_by_name) {
        ctx->dsp_hw_verified = false;
        ctx->smartpa_protected = false;
        snprintf(ctx->smartpa_mode_reason, sizeof(ctx->smartpa_mode_reason), "FAIL_NO_TINYALSA");
        return;
    }
    void *mixer = ctx->fn_mixer_open(0u);
    if (!mixer) {
        ctx->dsp_hw_verified = false;
        ctx->smartpa_protected = false;
        snprintf(ctx->smartpa_mode_reason, sizeof(ctx->smartpa_mode_reason), "FAIL_MIXER_OPEN");
        return;
    }
    (void)probe_and_verify_cs35l43_halo_dsp(ctx, mixer, false);
    ctx->fn_mixer_close(mixer);
}

static int mixer_get_int(struct xr_audio_ctx *ctx, void *mixer, const char *name) {
    void *ctl = ctx->fn_mixer_get_ctl_by_name(mixer, name);
    if (!ctl || !ctx->fn_mixer_ctl_get_value) return -1;
    return ctx->fn_mixer_ctl_get_value(ctl, 0u);
}

static void mixer_set_int_force(struct xr_audio_ctx *ctx, void *mixer,
                                const char *name, int val) {
    void *ctl = ctx->fn_mixer_get_ctl_by_name(mixer, name);
    if (ctl && ctx->fn_mixer_ctl_set_value) {
        (void)ctx->fn_mixer_ctl_set_value(ctl, 0u, val);
    }
}

static void mixer_set_int_if_zero(struct xr_audio_ctx *ctx, void *mixer,
                                  const char *name, int val) {
    void *ctl = ctx->fn_mixer_get_ctl_by_name(mixer, name);
    if (!ctl) return;
    int cur = ctx->fn_mixer_ctl_get_value ? ctx->fn_mixer_ctl_get_value(ctl, 0u) : 0;
    if (cur <= 0 && ctx->fn_mixer_ctl_set_value) {
        (void)ctx->fn_mixer_ctl_set_value(ctl, 0u, val);
    }
}

static void mixer_clamp_int_safe(struct xr_audio_ctx *ctx, void *mixer,
                                 const char *name, int min_val, int max_val, int fallback_val) {
    void *ctl = ctx->fn_mixer_get_ctl_by_name(mixer, name);
    if (!ctl || !ctx->fn_mixer_ctl_set_value) return;
    int cur = ctx->fn_mixer_ctl_get_value ? ctx->fn_mixer_ctl_get_value(ctl, 0u) : 0;
    if (cur < min_val) {
        (void)ctx->fn_mixer_ctl_set_value(ctl, 0u, fallback_val);
    } else if (cur > max_val) {
        (void)ctx->fn_mixer_ctl_set_value(ctl, 0u, max_val);
    }
}

static void mixer_set_enum(struct xr_audio_ctx *ctx, void *mixer,
                           const char *name, const char *enum_str) {
    if (!ctx->fn_mixer_ctl_set_enum_by_string) return;
    void *ctl = ctx->fn_mixer_get_ctl_by_name(mixer, name);
    if (ctl) {
        (void)ctx->fn_mixer_ctl_set_enum_by_string(ctl, enum_str);
    }
}

static bool parse_calr_int_after_label(const char *buf, const char *label, int32_t *out_val) {
    if (!buf || !label || !out_val) return false;
    const char *p = strstr(buf, label);
    if (!p) return false;
    p += strlen(label);
    while (*p != '\0' && *p != '\n' && *p != '\r' && (*p < '0' || *p > '9') && *p != '-') {
        p++;
    }
    if (*p < '0' || *p > '9') return false;
    char *endp = NULL;
    long v = strtol(p, &endp, 10);
    if (endp == p || v < 6500l || v > 14000l) return false;
    *out_val = (int32_t)v;
    return true;
}

bool xr_audio_parse_smartpa_calr_blob(const uint8_t *raw, size_t len,
                                      int32_t *out_t, int32_t *out_b) {
    if (!raw || len == 0u || !out_t || !out_b) return false;
    *out_t = 0;
    *out_b = 0;

    /* Format 1: Xiaomi factory persist binary (/mnt/vendor/persist/audio/crus_calr.bin, 8B LE <ii):
     *   slot[0] = Top (T) CS35L43 @ I2C 0x41, slot[1] = Bottom (B) CS35L43 @ I2C 0x40. */
    if (len >= 8u) {
        int32_t v0 = 0, v1 = 0;
        memcpy(&v0, raw, 4u);
        memcpy(&v1, raw + 4u, 4u);
        if (v0 >= 6500 && v0 <= 14000 && v1 >= 6500 && v1 <= 14000) {
            *out_t = v0;
            *out_b = v1;
            return true;
        }
    }

    /* Format 2: Xiaomi factory persist ASCII (/mnt/vendor/persist/audio/crus_calr.txt):
     *   "CH[0] T : <int> (...)\nCH[1] B : <int> (...)\n" or generic two-integer ASCII. */
    char txt[256];
    size_t cpy = (len < sizeof(txt) - 1u) ? len : (sizeof(txt) - 1u);
    for (size_t i = 0; i < cpy; i++) {
        txt[i] = (raw[i] == '\0') ? ' ' : (char)raw[i];
    }
    txt[cpy] = '\0';

    int32_t lt = 0, lb = 0;
    bool got_t = parse_calr_int_after_label(txt, "T :", &lt) ||
                 parse_calr_int_after_label(txt, "T:", &lt) ||
                 parse_calr_int_after_label(txt, "CH[0]", &lt);
    bool got_b = parse_calr_int_after_label(txt, "B :", &lb) ||
                 parse_calr_int_after_label(txt, "B:", &lb) ||
                 parse_calr_int_after_label(txt, "CH[1]", &lb);
    if (got_t && got_b) {
        *out_t = lt;
        *out_b = lb;
        return true;
    }

    /* Fallback: scan first two valid decimal integers in [6500..14000] */
    int32_t found[2] = { 0, 0 };
    size_t nf = 0u;
    const char *p = txt;
    while (*p != '\0' && nf < 2u) {
        if (*p >= '0' && *p <= '9') {
            char *endp = NULL;
            long v = strtol(p, &endp, 10);
            if (endp != p) {
                if (v >= 6500l && v <= 14000l) {
                    found[nf++] = (int32_t)v;
                }
                p = endp;
                continue;
            }
        }
        p++;
    }
    if (nf == 2u) {
        *out_t = found[0];
        *out_b = found[1];
        return true;
    }
    return false;
}

static void load_persist_smartpa_calr_once(struct xr_audio_ctx *ctx) {
    if (!ctx) return;
    const char *env_p = getenv("DIJUN_SMARTPA_CALR_PATH");
    const char *env_norm = (env_p && env_p[0] != '\0') ? env_p : "";
    bool env_changed = (strcmp(ctx->calr_env_cached, env_norm) != 0);
    if (env_changed) {
        snprintf(ctx->calr_env_cached, sizeof(ctx->calr_env_cached), "%s", env_norm);
        ctx->calr_checked = false;
        ctx->calr_last_probe_ms = 0ull;
    }
    if (__atomic_load_n(&ctx->calr_valid, __ATOMIC_ACQUIRE) && !env_changed) return;

    uint64_t now_ms = br_mono_ms();
    if (ctx->calr_checked && !env_changed &&
        ctx->calr_last_probe_ms != 0ull && now_ms >= ctx->calr_last_probe_ms &&
        (now_ms - ctx->calr_last_probe_ms) < 500ull) {
        return;
    }
    ctx->calr_checked = true;
    ctx->calr_last_probe_ms = now_ms;

    const char *cands[5] = {
        (env_p && env_p[0] != '\0') ? env_p : NULL,
        "/mnt/vendor/persist/audio/crus_calr.bin",
        "/mnt/vendor/persist/audio/crus_calr.txt",
        "/mnt/modem/mnt/vendor/persist/audio/crus_calr.bin",
        "/mnt/modem/mnt/vendor/persist/audio/crus_calr.txt",
    };
    size_t max_i = (env_p && env_p[0] != '\0') ? 1u : 5u;
    for (size_t i = 0; i < max_i; i++) {
        if (!cands[i]) continue;
        int fd = xr_open_reg_nofollow(cands[i], O_RDONLY, 0);
        if (fd < 0) continue;
        uint8_t raw[192];
        memset(raw, 0, sizeof(raw));
        ssize_t nr = xr_read_small_fd(fd, raw, sizeof(raw) - 1u);
        close(fd);
        if (nr <= 0) continue;
        int32_t pt = 0, pb = 0;
        if (xr_audio_parse_smartpa_calr_blob(raw, (size_t)nr, &pt, &pb)) {
            if (ctx->initialized) pthread_mutex_lock(&ctx->profile_lock);
            ctx->calr_t = pt;
            ctx->calr_b = pb;
            if (ctx->initialized) pthread_mutex_unlock(&ctx->profile_lock);
            snprintf(ctx->calr_source_path, sizeof(ctx->calr_source_path), "%s", cands[i]);
            break;
        }
    }
    if (ctx->initialized) pthread_mutex_lock(&ctx->profile_lock);
    bool cv_now = (ctx->calr_b >= 6500 && ctx->calr_b <= 14000 &&
                   ctx->calr_t >= 6500 && ctx->calr_t <= 14000);
    __atomic_store_n(&ctx->calr_valid, cv_now, __ATOMIC_RELEASE);
    if (ctx->initialized) pthread_mutex_unlock(&ctx->profile_lock);
}

static void sync_persist_smartpa_calr_once(struct xr_audio_ctx *ctx, void *mixer) {
    if (!ctx) return;
    load_persist_smartpa_calr_once(ctx);
    if (!mixer) return;
    /* Always write factory CAL_R into "B/T DSP Set CAL_R" (caches cs35l43->calr pre-PMU and writes
     * live Protect Lite CAL_R_SEL/CAL_R_INIT once cs_dsp.running is active). */
    if (ctx->initialized) pthread_mutex_lock(&ctx->profile_lock);
    int32_t cb = ctx->calr_b;
    int32_t ct = ctx->calr_t;
    bool cv = __atomic_load_n(&ctx->calr_valid, __ATOMIC_ACQUIRE);
    if (ctx->initialized) pthread_mutex_unlock(&ctx->profile_lock);
    if (cb >= 6500 && cb <= 14000) {
        mixer_set_int_force(ctx, mixer, "B DSP Set CAL_R", cb);
    }
    if (ct >= 6500 && ct <= 14000) {
        mixer_set_int_force(ctx, mixer, "T DSP Set CAL_R", ct);
    }
    if (!cv) {
        int mb = mixer_get_int(ctx, mixer, "B DSP Set CAL_R");
        int mt = mixer_get_int(ctx, mixer, "T DSP Set CAL_R");
        if (mb >= 6500 && mb <= 14000 && mt >= 6500 && mt <= 14000) {
            if (ctx->initialized) pthread_mutex_lock(&ctx->profile_lock);
            ctx->calr_b = mb;
            ctx->calr_t = mt;
            __atomic_store_n(&ctx->calr_valid, true, __ATOMIC_RELEASE);
            if (ctx->initialized) pthread_mutex_unlock(&ctx->profile_lock);
            snprintf(ctx->calr_source_path, sizeof(ctx->calr_source_path), "alsa:DSP_Set_CAL_R");
        }
    }
}

static void xr_audio_compute_speaker_hw_gains_locked(struct xr_audio_ctx *ctx) {
    if (!ctx) return;
    bool cv = (ctx->calr_b >= 6500 && ctx->calr_b <= 14000 &&
               ctx->calr_t >= 6500 && ctx->calr_t <= 14000);
    __atomic_store_n(&ctx->calr_valid, cv, __ATOMIC_RELEASE);
    bool full_pwr = (ctx->profile.speaker_full_power != 0u);
    /* baseline-T4 (AGENTS.md Rule 8): Require BOTH verified CS35L43 Halo DSP AND valid factory CAL_R
     * before unlocking 18/18 dB (409/409). Without valid CAL_R or Halo DSP -> strict 10/10 dB Fail-Safe! */
    bool hw_prot = (ctx->dsp_hw_verified && ctx->smartpa_protected && cv);
    if (!hw_prot) {
        /* Fail-Safe when CS35L43 Halo DSP or factory CAL_R is not verified */
        ctx->eff_b_amp_gain = XR_SPEAKER_AMP_GAIN_UNPROTECTED;
        ctx->eff_t_amp_gain = XR_SPEAKER_AMP_GAIN_UNPROTECTED;
        ctx->eff_b_dig_vol  = XR_SPEAKER_B_DIG_VOL_UNPROTECTED;
        ctx->eff_t_dig_vol  = XR_SPEAKER_T_DIG_VOL_UNPROTECTED;
    } else if (full_pwr) {
        /* Verified CS35L43 Halo DSP + real factory CAL_R: stock OS4.0.5.0 18 dB / 18 dB + 409 (0.00 dB) */
        ctx->eff_b_amp_gain = XR_SPEAKER_B_AMP_GAIN_PROTECTED;
        ctx->eff_t_amp_gain = XR_SPEAKER_T_AMP_GAIN_MEDIA;
        ctx->eff_b_dig_vol  = XR_SPEAKER_B_DIG_VOL_PROTECTED;
        ctx->eff_t_dig_vol  = XR_SPEAKER_T_DIG_VOL_PROTECTED;
    } else {
        /* Conservative margin when Halo DSP + CAL_R verified but full-power explicitly disabled */
        ctx->eff_b_amp_gain = XR_SPEAKER_B_AMP_GAIN_SAFE;
        ctx->eff_t_amp_gain = XR_SPEAKER_T_AMP_GAIN_SAFE;
        ctx->eff_b_dig_vol  = XR_SPEAKER_B_DIG_VOL_SAFE;
        ctx->eff_t_dig_vol  = XR_SPEAKER_T_DIG_VOL_SAFE;
    }
}

void xr_audio_compute_speaker_hw_gains(struct xr_audio_ctx *ctx) {
    if (!ctx) return;
    if (ctx->initialized) {
        pthread_mutex_lock(&ctx->profile_lock);
        xr_audio_compute_speaker_hw_gains_locked(ctx);
        pthread_mutex_unlock(&ctx->profile_lock);
    } else {
        xr_audio_compute_speaker_hw_gains_locked(ctx);
    }
}

/* Mod04 C8: Non-blocking bounded delayed post-PMU Halo DSP re-probe state machine.
 * After the first speaker pcm_writei kicks SND_SOC_DAPM_POST_PMU, re-probe every 50 ms
 * up to 6 attempts (300 ms total) with ZERO usleep blocking on the audio render thread.
 * During retries, keep pre_pmu_armed (B/T PCM Source = DSP) and 10 dB safe gain clamp;
 * unlock smartpa=1 guard12db=0 immediately when calr_live != 0/0, or Fail-Safe revert to
 * ASPRX1 + guard12db=1 once all 6 attempts expire. */
#define XR_DSP_REPROBE_INTERVAL_MS   50ull
#define XR_DSP_REPROBE_MAX_ATTEMPTS  6u
#define XR_DSP_REPROBE_MAX_WINDOW_MS 600ull
#define XR_DSP_REPROBE_SLOTS         16u

struct xr_dsp_reprobe_slot {
    const struct xr_audio_ctx *ctx;
    uint64_t first_write_ms;
    uint64_t anchor_ms;
    uint64_t gen;
    uint32_t attempts;
    bool     armed;
    bool     probing;
};

static pthread_mutex_t g_dsp_reprobe_mu = PTHREAD_MUTEX_INITIALIZER;
static struct xr_dsp_reprobe_slot g_dsp_reprobe_slots[XR_DSP_REPROBE_SLOTS];

static void xr_audio_reset_dsp_reprobe_state(struct xr_audio_ctx *ctx, bool clear_latch) {
    if (!ctx) return;
    pthread_mutex_lock(&g_dsp_reprobe_mu);
    for (size_t i = 0; i < XR_DSP_REPROBE_SLOTS; i++) {
        if (g_dsp_reprobe_slots[i].ctx == ctx) {
            g_dsp_reprobe_slots[i].gen++;
            g_dsp_reprobe_slots[i].first_write_ms = 0ull;
            g_dsp_reprobe_slots[i].anchor_ms = 0ull;
            g_dsp_reprobe_slots[i].attempts = 0u;
            g_dsp_reprobe_slots[i].armed = false;
            g_dsp_reprobe_slots[i].probing = false;
            g_dsp_reprobe_slots[i].ctx = NULL;
        }
    }
    if (clear_latch) {
        __atomic_store_n(&ctx->post_playback_dsp_reprobed, false, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&g_dsp_reprobe_mu);
}

static void sync_alsa_out_controls(struct xr_audio_ctx *ctx, uint32_t route_id) {
    if (!ctx) return;
    load_persist_smartpa_calr_once(ctx);
    xr_audio_compute_speaker_hw_gains(ctx);

    if (ctx->mock_mode || !ctx->fn_mixer_open || !ctx->fn_mixer_close ||
        !ctx->fn_mixer_get_ctl_by_name) {
        return;
    }
    if (route_id != DIJUN_AUDIO_ROUTE_SPEAKER &&
        route_id != DIJUN_AUDIO_ROUTE_EARPIECE &&
        route_id != DIJUN_AUDIO_ROUTE_DP_AUX) {
        return;
    }
    void *mixer = ctx->fn_mixer_open(0u);
    if (!mixer) return;
    if (route_id == DIJUN_AUDIO_ROUTE_DP_AUX) {
        mixer_set_int_force(ctx, mixer, "B AMP Enable Switch", 0);
        mixer_set_int_force(ctx, mixer, "T AMP Enable Switch", 0);
        mixer_set_int_force(ctx, mixer, "T Enable RCV Pin Control", 1);
        bridge_diag_logf("alsa_out route=dp_aux b_en=0 t_en=0 rcv_pin=1");
        ctx->fn_mixer_close(mixer);
        return;
    }
    if (route_id == DIJUN_AUDIO_ROUTE_SPEAKER) {
        /* Attempt real CS35L43 Halo DSP activation, then verify hardware truth via kcontrols.
         * CRITICAL DAPM FIX: Before the first speaker PCM write triggers SND_SOC_DAPM_POST_PMU
         * (cs35l43_apply_calibration + MBOX_CMD_AUDIO_PLAY), cs_dsp.running is still 0 so
         * "B/T DSP Mode" reads 0. Keep "B/T PCM Source" == "DSP" while pre-PMU armed (with
         * hardware gain safely clamped at 10/10 dB!) so DAPM powers up DSP1 on first pcm_writei,
         * then re-verify post-PMU to unlock 18/18 dB (or revert to ASPRX1 if DSP fails to boot). */
        bool was_verified = (ctx->dsp_hw_verified && ctx->smartpa_protected);
        bool dsp_ok = probe_and_verify_cs35l43_halo_dsp(ctx, mixer, true);
        xr_audio_compute_speaker_hw_gains(ctx);
        bool calr_ok = __atomic_load_n(&ctx->calr_valid, __ATOMIC_ACQUIRE);
        bool dsp_armed_pre_pmu = (!dsp_ok) &&
                                 calr_ok &&
                                 ctx->dsp_probe.preload_b == 1 &&
                                 ctx->dsp_probe.preload_t == 1 &&
                                 ctx->dsp_probe.fw_prot_b &&
                                 ctx->dsp_probe.fw_prot_t &&
                                 (!__atomic_load_n(&ctx->post_playback_dsp_reprobed, __ATOMIC_ACQUIRE));
        if (!dsp_ok && !dsp_armed_pre_pmu) {
            /* Strict Fail-Safe: revert PCM Source to ASPRX1, clamp Amp Gain <= 10 & Dig Vol safe */
            mixer_set_enum(ctx, mixer, "B PCM Source", "ASPRX1");
            mixer_set_enum(ctx, mixer, "T PCM Source", "ASPRX1");
        }
        if (ctx->initialized) pthread_mutex_lock(&ctx->profile_lock);
        uint32_t eb_gain = ctx->eff_b_amp_gain;
        uint32_t et_gain = ctx->eff_t_amp_gain;
        uint32_t eb_vol  = ctx->eff_b_dig_vol;
        uint32_t et_vol  = ctx->eff_t_dig_vol;
        if (ctx->initialized) pthread_mutex_unlock(&ctx->profile_lock);
        mixer_set_int_force(ctx, mixer, "B Amp Gain", (int)eb_gain);
        mixer_set_int_force(ctx, mixer, "T Amp Gain", (int)et_gain);
        mixer_set_int_force(ctx, mixer, "B Digital PCM Volume", (int)eb_vol);
        mixer_set_int_force(ctx, mixer, "T Digital PCM Volume", (int)et_vol);
        mixer_set_int_force(ctx, mixer, "T Enable RCV Pin Control", 1);
        mixer_set_int_force(ctx, mixer, "B AMP Enable Switch", 1);
        mixer_set_int_force(ctx, mixer, "T AMP Enable Switch", 1);

        if (!ctx->out_ctl_logged || (dsp_ok && !was_verified)) {
            ctx->out_ctl_logged = true;
            bridge_diag_logf(
                "alsa_out route=speaker dsp_hw_verified=%d smartpa=%d pre_pmu_armed=%d reason=%s mode_b=%d mode_t=%d pcm_dsp=%d/%d calr_live=%d/%d calr_ok=%d calr_src=%s b_vol=%d t_vol=%d b_gain=%d t_gain=%d",
                (int)ctx->dsp_hw_verified, (int)ctx->smartpa_protected,
                (int)dsp_armed_pre_pmu,
                ctx->smartpa_mode_reason[0] ? ctx->smartpa_mode_reason : "UNINIT",
                ctx->dsp_probe.dsp_mode_b, ctx->dsp_probe.dsp_mode_t,
                (int)ctx->dsp_probe.pcm_src_dsp_b, (int)ctx->dsp_probe.pcm_src_dsp_t,
                ctx->dsp_probe.live_calr_b, ctx->dsp_probe.live_calr_t,
                (int)calr_ok,
                ctx->calr_source_path[0] ? ctx->calr_source_path : "none",
                mixer_get_int(ctx, mixer, "B Digital PCM Volume"),
                mixer_get_int(ctx, mixer, "T Digital PCM Volume"),
                mixer_get_int(ctx, mixer, "B Amp Gain"),
                mixer_get_int(ctx, mixer, "T Amp Gain"));
        }
        xr_audio_write_runtime_state(ctx);
    } else {
        mixer_set_int_force(ctx, mixer, "T Enable RCV Pin Control", 0);
        mixer_set_enum(ctx, mixer, "T PCM Source", "ASPRX1");
        mixer_set_int_force(ctx, mixer, "T Amp Gain", 13);
        mixer_clamp_int_safe(ctx, mixer, "T Digital PCM Volume", 1, 409, 409);
        mixer_set_int_force(ctx, mixer, "T AMP Enable Switch", 1);
        mixer_set_int_force(ctx, mixer, "B AMP Enable Switch", 0);
    }
    ctx->fn_mixer_close(mixer);
}

static void sync_alsa_in_controls(struct xr_audio_ctx *ctx, uint32_t route_id) {
    if (!ctx || ctx->mock_mode || !ctx->fn_mixer_open || !ctx->fn_mixer_close ||
        !ctx->fn_mixer_get_ctl_by_name) {
        return;
    }
    if (route_id != DIJUN_AUDIO_ROUTE_BUILTIN_MIC &&
        route_id != DIJUN_AUDIO_ROUTE_BACK_MIC &&
        route_id != DIJUN_AUDIO_ROUTE_HEADSET_MIC) {
        return;
    }
    void *mixer = ctx->fn_mixer_open(0u);
    if (!mixer) return;
    mixer_set_enum(ctx, mixer, "DMIC Supply Mux", "OFF");
    mixer_set_enum(ctx, mixer, "IN1 Mode", "Analog");
    mixer_set_enum(ctx, mixer, "IN2 Mode", "Analog");
    mixer_set_enum(ctx, mixer, "IN3 Mode", "Analog");
    mixer_set_int_if_zero(ctx, mixer, "IN1L Digital Volume", 128);
    mixer_set_int_if_zero(ctx, mixer, "IN1R Digital Volume", 128);
    mixer_set_int_if_zero(ctx, mixer, "IN2L Digital Volume", 128);
    mixer_set_int_if_zero(ctx, mixer, "IN2R Digital Volume", 128);
    mixer_set_int_if_zero(ctx, mixer, "IN3L Digital Volume", 128);
    mixer_set_int_if_zero(ctx, mixer, "IN1L Volume", 20);
    mixer_set_int_if_zero(ctx, mixer, "IN1R Volume", 20);
    mixer_set_int_if_zero(ctx, mixer, "IN2L Volume", 20);
    mixer_set_int_if_zero(ctx, mixer, "IN2R Volume", 20);
    mixer_set_int_if_zero(ctx, mixer, "IN3L Volume", 20);
    ctx->fn_mixer_close(mixer);
}

static void refresh_compat_active_path_out(struct xr_audio_ctx *ctx) {
    if (!ctx) return;
    static const uint32_t k_pref[XR_AUDIO_PLAYBACK_FE_SLOTS] = { 1u, 2u, 0u, 3u };
    for (size_t i = 0; i < XR_AUDIO_PLAYBACK_FE_SLOTS; i++) {
        uint32_t d = k_pref[i];
        if (ctx->active_fe_path_out[d][0] != '\0') {
            snprintf(ctx->active_path_out, sizeof(ctx->active_path_out), "%s",
                     ctx->active_fe_path_out[d]);
            return;
        }
    }
    ctx->active_path_out[0] = '\0';
}

static void reset_all_fe_paths_out(struct xr_audio_ctx *ctx) {
    if (!ctx) return;
    bool matched_compat = false;
    for (uint32_t d = 0u; d < XR_AUDIO_PLAYBACK_FE_SLOTS; d++) {
        if (ctx->active_fe_path_out[d][0] != '\0') {
            if (ctx->active_path_out[0] != '\0' &&
                strcmp(ctx->active_fe_path_out[d], ctx->active_path_out) == 0) {
                matched_compat = true;
            }
            if (ctx->ar_handle && ctx->fn_ar_reset_and_update) {
                (void)ctx->fn_ar_reset_and_update(ctx->ar_handle, ctx->active_fe_path_out[d]);
            }
            ctx->active_fe_path_out[d][0] = '\0';
        }
    }
    if (!matched_compat && ctx->active_path_out[0] != '\0' &&
        ctx->ar_handle && ctx->fn_ar_reset_and_update) {
        (void)ctx->fn_ar_reset_and_update(ctx->ar_handle, ctx->active_path_out);
    }
    ctx->active_path_out[0] = '\0';
}

static void reset_fe_xml_route_out(struct xr_audio_ctx *ctx, uint32_t pcm_dev) {
    if (!ctx || pcm_dev >= XR_AUDIO_PLAYBACK_FE_SLOTS) return;
    if (ctx->active_fe_path_out[pcm_dev][0] != '\0') {
        if (ctx->ar_handle && ctx->fn_ar_reset_and_update) {
            (void)ctx->fn_ar_reset_and_update(ctx->ar_handle, ctx->active_fe_path_out[pcm_dev]);
        }
        ctx->active_fe_path_out[pcm_dev][0] = '\0';
        refresh_compat_active_path_out(ctx);
    }
}

static void apply_fe_only_xml_route_out(struct xr_audio_ctx *ctx, uint32_t pcm_dev,
                                        const char *uc_path) {
    if (!ctx || !uc_path || pcm_dev >= XR_AUDIO_PLAYBACK_FE_SLOTS) return;
    if (ctx->ar_handle && ctx->fn_ar_apply_and_update) {
        if (strcmp(ctx->active_fe_path_out[pcm_dev], uc_path) != 0) {
            if (ctx->active_fe_path_out[pcm_dev][0] != '\0' && ctx->fn_ar_reset_and_update) {
                (void)ctx->fn_ar_reset_and_update(ctx->ar_handle, ctx->active_fe_path_out[pcm_dev]);
            }
            (void)ctx->fn_ar_apply_and_update(ctx->ar_handle, uc_path);
            snprintf(ctx->active_fe_path_out[pcm_dev], sizeof(ctx->active_fe_path_out[pcm_dev]),
                     "%s", uc_path);
        }
        snprintf(ctx->active_path_out, sizeof(ctx->active_path_out), "%s", uc_path);
    }
}

static void apply_xml_route_out_for_fe(struct xr_audio_ctx *ctx, uint32_t pcm_dev,
                                       const char *uc_path, const char *dev_path) {
    if (!ctx) return;
    if (ctx->ar_handle && ctx->fn_ar_apply_and_update) {
        bool dev_changed = (dev_path && strcmp(ctx->active_dev_out, dev_path) != 0);
        if (dev_changed) {
            reset_all_fe_paths_out(ctx);
            if (ctx->active_dev_out[0] != '\0' && ctx->fn_ar_reset_and_update) {
                (void)ctx->fn_ar_reset_and_update(ctx->ar_handle, ctx->active_dev_out);
                ctx->active_dev_out[0] = '\0';
            }
            (void)ctx->fn_ar_apply_and_update(ctx->ar_handle, dev_path);
            snprintf(ctx->active_dev_out, sizeof(ctx->active_dev_out), "%s", dev_path);
            for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
                const struct xr_audio_stream *os = &ctx->streams[i];
                if (!os->in_use || os->is_capture || os->bit_perfect_active) continue;
                uint32_t od = os->pcm_device_id;
                if (od < XR_AUDIO_PLAYBACK_FE_SLOTS && od != pcm_dev &&
                    ctx->active_fe_path_out[od][0] == '\0') {
                    const char *ouc = out_route_to_xml_path_for_dev(ctx->active_out_route, od, false);
                    if (ouc) {
                        (void)ctx->fn_ar_apply_and_update(ctx->ar_handle, ouc);
                        snprintf(ctx->active_fe_path_out[od], sizeof(ctx->active_fe_path_out[od]),
                                 "%s", ouc);
                    }
                }
            }
        }
        if (uc_path && pcm_dev < XR_AUDIO_PLAYBACK_FE_SLOTS) {
            apply_fe_only_xml_route_out(ctx, pcm_dev, uc_path);
        }
    }
    sync_alsa_out_controls(ctx, ctx->active_out_route);
}

static void apply_xml_route_out_all_active(struct xr_audio_ctx *ctx, uint32_t route_id) {
    if (!ctx) return;
    const char *dev_path = out_route_to_dev_path(route_id);
    if (ctx->ar_handle && ctx->fn_ar_apply_and_update) {
        bool dev_changed = (dev_path && strcmp(ctx->active_dev_out, dev_path) != 0);
        if (dev_changed) {
            reset_all_fe_paths_out(ctx);
            if (ctx->active_dev_out[0] != '\0' && ctx->fn_ar_reset_and_update) {
                (void)ctx->fn_ar_reset_and_update(ctx->ar_handle, ctx->active_dev_out);
                ctx->active_dev_out[0] = '\0';
            }
            (void)ctx->fn_ar_apply_and_update(ctx->ar_handle, dev_path);
            snprintf(ctx->active_dev_out, sizeof(ctx->active_dev_out), "%s", dev_path);
        }
        size_t applied_cnt = 0u;
        for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
            const struct xr_audio_stream *s = &ctx->streams[i];
            if (!s->in_use || s->is_capture || s->bit_perfect_active) continue;
            uint32_t d = s->pcm_device_id;
            if (d >= XR_AUDIO_PLAYBACK_FE_SLOTS) continue;
            const char *uc = out_route_to_xml_path_for_dev(route_id, d, false);
            if (!uc) {
                /* Route does not define a path for this FE (e.g. ULL on USB/BT/HDMI): fall back safely */
                uc = out_route_to_xml_path_for_dev(route_id, 1u, false);
            }
            if (uc) {
                apply_fe_only_xml_route_out(ctx, d, uc);
                applied_cnt++;
            }
        }
        if (applied_cnt == 0u) {
            const char *prim_uc = out_route_to_xml_path_for_dev(route_id, 1u, false);
            if (prim_uc) {
                apply_fe_only_xml_route_out(ctx, 1u, prim_uc);
            }
        }
    }
    sync_alsa_out_controls(ctx, route_id);
}

static void apply_xml_route_in(struct xr_audio_ctx *ctx, const char *uc_path, const char *dev_path) {
    if (!ctx) return;
    if (ctx->ar_handle && ctx->fn_ar_apply_and_update) {
        if (uc_path && strcmp(ctx->active_path_in, uc_path) != 0) {
            if (ctx->active_path_in[0] != '\0' && ctx->fn_ar_reset_and_update) {
                (void)ctx->fn_ar_reset_and_update(ctx->ar_handle, ctx->active_path_in);
                ctx->active_path_in[0] = '\0';
            }
        }
        if (dev_path && strcmp(ctx->active_dev_in, dev_path) != 0) {
            if (ctx->active_dev_in[0] != '\0' && ctx->fn_ar_reset_and_update) {
                (void)ctx->fn_ar_reset_and_update(ctx->ar_handle, ctx->active_dev_in);
            }
            (void)ctx->fn_ar_apply_and_update(ctx->ar_handle, dev_path);
            snprintf(ctx->active_dev_in, sizeof(ctx->active_dev_in), "%s", dev_path);
        }
        if (uc_path && strcmp(ctx->active_path_in, uc_path) != 0) {
            int arc = ctx->fn_ar_apply_and_update(ctx->ar_handle, uc_path);
            if (arc != 0 && strcmp(uc_path, "record camcorder") == 0) {
                uc_path = "record primary speaker mic";
                (void)ctx->fn_ar_apply_and_update(ctx->ar_handle, uc_path);
            } else if (arc != 0 && strncmp(uc_path, "record voice ", 13) == 0) {
                uc_path = in_route_to_xml_path(ctx->active_in_route, false);
                (void)ctx->fn_ar_apply_and_update(ctx->ar_handle, uc_path);
            }
            snprintf(ctx->active_path_in, sizeof(ctx->active_path_in), "%s", uc_path);
        }
    }
    sync_alsa_in_controls(ctx, ctx->active_in_route);
}

static bool has_stream_dir(const struct xr_audio_ctx *ctx, bool is_capture, bool only_running) {
    for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
        const struct xr_audio_stream *s = &ctx->streams[i];
        if (!s->in_use || s->is_capture != is_capture || s->is_incall_rec) continue;
        if (!is_capture && s->bit_perfect_active) continue;
        if (!only_running || __atomic_load_n(&s->running, __ATOMIC_ACQUIRE)) return true;
    }
    return false;
}

static bool xr_audio_playback_fe_in_use(const struct xr_audio_ctx *ctx, uint32_t pcm_dev,
                                        const struct xr_audio_stream *exclude, bool only_running) {
    for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
        const struct xr_audio_stream *s = &ctx->streams[i];
        if (!s->in_use || s == exclude || s->is_capture || s->bit_perfect_active) continue;
        if (s->pcm_device_id != pcm_dev) continue;
        if (!only_running || __atomic_load_n(&s->running, __ATOMIC_ACQUIRE)) return true;
    }
    return false;
}

static size_t xr_audio_build_playback_fe_candidates(uint32_t stream_flags, uint32_t route_id,
                                                    uint32_t out_cands[XR_AUDIO_PLAYBACK_FE_SLOTS]) {
    static const uint32_t k_mch_order[XR_AUDIO_PLAYBACK_FE_SLOTS]  = { 2u, 1u, 0u, 3u };
    static const uint32_t k_ull_order[XR_AUDIO_PLAYBACK_FE_SLOTS]  = { 0u, 1u, 2u, 3u };
    static const uint32_t k_prim_order[XR_AUDIO_PLAYBACK_FE_SLOTS] = { 1u, 2u, 0u, 3u };

    const uint32_t *order = k_prim_order;
    if ((stream_flags & DIJUN_AUDIO_FLAG_MULTICHANNEL) != 0u) {
        order = k_mch_order;
    } else if ((stream_flags & DIJUN_AUDIO_FLAG_LOW_LATENCY) != 0u) {
        order = k_ull_order;
    }

    size_t cnt = 0u;
    for (size_t i = 0; i < XR_AUDIO_PLAYBACK_FE_SLOTS; i++) {
        uint32_t dev = order[i];
        if (out_route_to_xml_path_for_dev(route_id, dev, false) != NULL) {
            out_cands[cnt++] = dev;
        }
    }
    if (cnt == 0u) {
        out_cands[cnt++] = 1u;
    }
    return cnt;
}

static bool has_incall_rec_stream(const struct xr_audio_ctx *ctx, bool only_running) {
    for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
        const struct xr_audio_stream *s = &ctx->streams[i];
        if (!s->in_use || !s->is_capture || !s->is_incall_rec) continue;
        if (!only_running || __atomic_load_n(&s->running, __ATOMIC_ACQUIRE)) return true;
    }
    return false;
}

uint32_t xr_audio_select_pcm_device(bool is_capture, uint32_t stream_flags, uint32_t call_mode) {
    (void)call_mode;
    bool low_lat = (stream_flags & DIJUN_AUDIO_FLAG_LOW_LATENCY) != 0u;
    bool mch = (stream_flags & DIJUN_AUDIO_FLAG_MULTICHANNEL) != 0u;
    if (is_capture) {
        if ((stream_flags & DIJUN_AUDIO_FLAG_INCALL_REC) != 0u) {
            return XR_AUDIO_PCM_DEV_INCALL_REC;
        }
        return low_lat ? 1u : 2u;
    }
    if (mch) return 2u;
    return low_lat ? 0u : 1u;
}

static void apply_incall_rec_route(struct xr_audio_ctx *ctx) {
    if (!ctx) return;
    if (ctx->ar_handle && ctx->fn_ar_apply_and_update && !ctx->active_incall_rec_path) {
        (void)ctx->fn_ar_apply_and_update(ctx->ar_handle, "record incall voice in");
        ctx->active_incall_rec_path = true;
    }
    if (!ctx->mock_mode && ctx->fn_mixer_open && ctx->fn_mixer_close && ctx->fn_mixer_get_ctl_by_name) {
        void *mx = ctx->fn_mixer_open(0u);
        if (mx) {
            mixer_set_int_force(ctx, mx, "XR_incall Mixer XR_TDM9_TX", 1);
            if (ctx->active_out_route == DIJUN_AUDIO_ROUTE_BT_SCO ||
                ctx->active_out_route == DIJUN_AUDIO_ROUTE_USB_HEADSET ||
                ctx->active_in_route == DIJUN_AUDIO_ROUTE_BT_SCO_MIC ||
                ctx->active_in_route == DIJUN_AUDIO_ROUTE_USB_MIC) {
                mixer_set_int_force(ctx, mx, "XR_incall Mixer XR_I2S4_TX", 1);
            }
            ctx->fn_mixer_close(mx);
        }
    }
    bridge_diag_logf("incall_rec_route applied out_route=%u in_route=%u call_mode=%u aidl=%d fk=%d silent=1",
                     ctx->active_out_route, ctx->active_in_route,
                     __atomic_load_n(&ctx->call_mode, __ATOMIC_ACQUIRE),
                     (int)ctx->aidl_incall_active, (int)ctx->fk_incall_active);
}

static void reset_incall_rec_route(struct xr_audio_ctx *ctx) {
    if (!ctx || !ctx->active_incall_rec_path) return;
    if (!ctx->fk_incall_active || ctx->aidl_incall_active) {
        if (ctx->ar_handle && ctx->fn_ar_reset_and_update) {
            (void)ctx->fn_ar_reset_and_update(ctx->ar_handle, "record incall voice in");
        }
        if (!ctx->mock_mode && ctx->fn_mixer_open && ctx->fn_mixer_close && ctx->fn_mixer_get_ctl_by_name) {
            void *mx = ctx->fn_mixer_open(0u);
            if (mx) {
                mixer_set_int_force(ctx, mx, "XR_incall Mixer XR_I2S4_TX", 0);
                mixer_set_int_force(ctx, mx, "XR_incall Mixer XR_TDM9_TX", 0);
                ctx->fn_mixer_close(mx);
            }
        }
        ctx->active_incall_rec_path = false;
        bridge_diag_logf("incall_rec_route reset call_mode=%u aidl=%d",
                         __atomic_load_n(&ctx->call_mode, __ATOMIC_ACQUIRE),
                         (int)ctx->aidl_incall_active);
    }
}

static void reset_xml_route_out(struct xr_audio_ctx *ctx) {
    if (!ctx) return;
    reset_all_fe_paths_out(ctx);
    if (ctx->active_dev_out[0] != '\0') {
        if (ctx->ar_handle && ctx->fn_ar_reset_and_update) {
            (void)ctx->fn_ar_reset_and_update(ctx->ar_handle, ctx->active_dev_out);
        }
        ctx->active_dev_out[0] = '\0';
    }
}

static void reset_xml_route_in(struct xr_audio_ctx *ctx) {
    if (!ctx || !ctx->ar_handle || !ctx->fn_ar_reset_and_update) return;
    if (ctx->active_path_in[0] != '\0') {
        (void)ctx->fn_ar_reset_and_update(ctx->ar_handle, ctx->active_path_in);
        ctx->active_path_in[0] = '\0';
    }
    if (ctx->active_dev_in[0] != '\0') {
        (void)ctx->fn_ar_reset_and_update(ctx->ar_handle, ctx->active_dev_in);
        ctx->active_dev_in[0] = '\0';
    }
}

static void apply_voice_xml_route_out(struct xr_audio_ctx *ctx, const char *uc_path, const char *dev_path) {
    if (!ctx) return;
    if (ctx->ar_handle && ctx->fn_ar_apply_and_update) {
        if (uc_path && strcmp(ctx->active_voice_path_out, uc_path) != 0) {
            if (ctx->active_voice_path_out[0] != '\0' && ctx->fn_ar_reset_and_update) {
                (void)ctx->fn_ar_reset_and_update(ctx->ar_handle, ctx->active_voice_path_out);
            }
        }
        if (dev_path && strcmp(ctx->active_voice_dev_out, dev_path) != 0) {
            if (ctx->active_voice_dev_out[0] != '\0' && ctx->fn_ar_reset_and_update) {
                (void)ctx->fn_ar_reset_and_update(ctx->ar_handle, ctx->active_voice_dev_out);
            }
            (void)ctx->fn_ar_apply_and_update(ctx->ar_handle, dev_path);
            snprintf(ctx->active_voice_dev_out, sizeof(ctx->active_voice_dev_out), "%s", dev_path);
        }
        if (uc_path && strcmp(ctx->active_voice_path_out, uc_path) != 0) {
            (void)ctx->fn_ar_apply_and_update(ctx->ar_handle, uc_path);
            snprintf(ctx->active_voice_path_out, sizeof(ctx->active_voice_path_out), "%s", uc_path);
        }
    }
    sync_alsa_out_controls(ctx, ctx->active_out_route);
}

static void apply_voice_xml_route_in(struct xr_audio_ctx *ctx, const char *uc_path, const char *dev_path) {
    if (!ctx) return;
    if (ctx->ar_handle && ctx->fn_ar_apply_and_update) {
        if (uc_path && strcmp(ctx->active_voice_path_in, uc_path) != 0) {
            if (ctx->active_voice_path_in[0] != '\0' && ctx->fn_ar_reset_and_update) {
                (void)ctx->fn_ar_reset_and_update(ctx->ar_handle, ctx->active_voice_path_in);
            }
        }
        if (dev_path && strcmp(ctx->active_voice_dev_in, dev_path) != 0) {
            if (ctx->active_voice_dev_in[0] != '\0' && ctx->fn_ar_reset_and_update) {
                (void)ctx->fn_ar_reset_and_update(ctx->ar_handle, ctx->active_voice_dev_in);
            }
            (void)ctx->fn_ar_apply_and_update(ctx->ar_handle, dev_path);
            snprintf(ctx->active_voice_dev_in, sizeof(ctx->active_voice_dev_in), "%s", dev_path);
        }
        if (uc_path && strcmp(ctx->active_voice_path_in, uc_path) != 0) {
            (void)ctx->fn_ar_apply_and_update(ctx->ar_handle, uc_path);
            snprintf(ctx->active_voice_path_in, sizeof(ctx->active_voice_path_in), "%s", uc_path);
        }
    }
    sync_alsa_in_controls(ctx, ctx->active_in_route);
}

static void reset_voice_xml_routes(struct xr_audio_ctx *ctx) {
    if (!ctx || !ctx->ar_handle || !ctx->fn_ar_reset_and_update) return;
    if (ctx->active_voice_path_out[0] != '\0') {
        (void)ctx->fn_ar_reset_and_update(ctx->ar_handle, ctx->active_voice_path_out);
        ctx->active_voice_path_out[0] = '\0';
    }
    if (ctx->active_voice_dev_out[0] != '\0') {
        (void)ctx->fn_ar_reset_and_update(ctx->ar_handle, ctx->active_voice_dev_out);
        ctx->active_voice_dev_out[0] = '\0';
    }
    if (ctx->active_voice_path_in[0] != '\0') {
        (void)ctx->fn_ar_reset_and_update(ctx->ar_handle, ctx->active_voice_path_in);
        ctx->active_voice_path_in[0] = '\0';
    }
    if (ctx->active_voice_dev_in[0] != '\0') {
        (void)ctx->fn_ar_reset_and_update(ctx->ar_handle, ctx->active_voice_dev_in);
        ctx->active_voice_dev_in[0] = '\0';
    }
}

void *xr_audio_load_route_xml(struct xr_audio_ctx *ctx,
                              const char *odm_path, const char *vendor_path) {
    if (!ctx) return NULL;
    snprintf(ctx->loaded_route_xml, sizeof(ctx->loaded_route_xml), "none");
    if (!ctx->fn_ar_init) return NULL;

    void *ar = NULL;
    if (odm_path && odm_path[0] != '\0' && access(odm_path, R_OK) == 0) {
        ar = ctx->fn_ar_init(0, odm_path);
        if (ar) {
            snprintf(ctx->loaded_route_xml, sizeof(ctx->loaded_route_xml), "%s", odm_path);
            ctx->ar_handle = ar;
            bridge_diag_logf("route_xml loaded=primary path=%s", ctx->loaded_route_xml);
            return ar;
        }
        bridge_diag_logf("route_xml primary_init_failed path=%s fallback=%s",
                         odm_path, vendor_path ? vendor_path : "none");
    }
    if (vendor_path && vendor_path[0] != '\0' && access(vendor_path, R_OK) == 0) {
        ar = ctx->fn_ar_init(0, vendor_path);
        if (ar) {
            snprintf(ctx->loaded_route_xml, sizeof(ctx->loaded_route_xml), "%s", vendor_path);
            ctx->ar_handle = ar;
            bridge_diag_logf("route_xml loaded=fallback path=%s", ctx->loaded_route_xml);
            return ar;
        }
        bridge_diag_logf("route_xml fallback_init_failed path=%s", vendor_path);
    } else {
        bridge_diag_logf("route_xml none_available odm=%s vendor=%s",
                         odm_path ? odm_path : "null",
                         vendor_path ? vendor_path : "null");
    }
    ctx->ar_handle = NULL;
    return NULL;
}

static void refresh_dp_audio_policy_if_changed(struct xr_audio_ctx *ctx, bool force) {
    if (!ctx) return;
    uint64_t now_ms = br_mono_ms();
    pthread_mutex_lock(&ctx->profile_lock);
    if (!force && ctx->dp_policy_last_stat_ms != 0ull && now_ms >= ctx->dp_policy_last_stat_ms &&
        (now_ms - ctx->dp_policy_last_stat_ms) < 250ull) {
        pthread_mutex_unlock(&ctx->profile_lock);
        return;
    }
    ctx->dp_policy_last_stat_ms = now_ms;
    bool was_present = ctx->dp_policy_present;
    int64_t prev_sec = ctx->dp_policy_mtime_sec;
    int64_t prev_nsec = ctx->dp_policy_mtime_nsec;
    pthread_mutex_unlock(&ctx->profile_lock);

    const char *path = getenv("DIJUN_DP_AUDIO_POLICY_PATH");
    if (!path || path[0] == '\0') path = XR_DP_AUDIO_POLICY_DEFAULT;

    struct stat st;
    if (xr_stat_reg_nofollow(path, &st) != 0) {
        if (was_present) {
            pthread_mutex_lock(&ctx->profile_lock);
            ctx->dp_policy_present = false;
            ctx->dp_policy_mtime_sec = 0;
            ctx->dp_policy_mtime_nsec = 0;
            ctx->dp_bit_exact_lpcm = true;
            pthread_mutex_unlock(&ctx->profile_lock);
        }
        return;
    }
    int64_t ms = (int64_t)st.st_mtim.tv_sec;
    int64_t mn = (int64_t)st.st_mtim.tv_nsec;
    if (!force && was_present && ms == prev_sec && mn == prev_nsec) {
        return;
    }

    int fd = xr_open_reg_nofollow(path, O_RDONLY, 0);
    if (fd < 0) return;
    char buf[1024];
    ssize_t nr = xr_read_small_fd(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (nr <= 0) return;
    buf[nr] = '\0';

    bool bit_exact = true;
    char *saveptr = NULL;
    for (char *line = strtok_r(buf, "\r\n", &saveptr); line != NULL;
         line = strtok_r(NULL, "\r\n", &saveptr)) {
        while (*line == ' ' || *line == '\t') ++line;
        if (*line == '#' || *line == '\0') continue;
        if (strncmp(line, "bit_exact_lpcm", 14) == 0) {
            const char *eq = strchr(line, '=');
            if (eq) {
                ++eq;
                while (*eq == ' ' || *eq == '\t') ++eq;
                bit_exact = (*eq != '0');
            }
        }
    }
    pthread_mutex_lock(&ctx->profile_lock);
    ctx->dp_bit_exact_lpcm = bit_exact;
    ctx->dp_policy_present = true;
    ctx->dp_policy_mtime_sec = ms;
    ctx->dp_policy_mtime_nsec = mn;
    pthread_mutex_unlock(&ctx->profile_lock);
}

static uint32_t dp_select_supported_rate_masked(uint32_t req_rate, uint32_t edid_max_rate, uint32_t edid_rates_mask) {
    /* Kernel dp_hw_ctrl_ops.c SDP InfoFrame legal rates + CEA-861 SAD byte-2 bitmask:
     * bit0=32k(0x01), bit1=44.1k(0x02), bit2=48k(0x04), bit4=96k(0x10), bit6=192k(0x40). */
    static const struct { uint32_t rate; uint32_t bit; } kRates[] = {
        { 32000u,  0x01u },
        { 44100u,  0x02u },
        { 48000u,  0x04u },
        { 96000u,  0x10u },
        { 192000u, 0x40u },
    };
    const uint32_t kAllSdpMask = 0x57u;
    uint32_t cap = (edid_max_rate >= 32000u && edid_max_rate <= 192000u) ? edid_max_rate : 192000u;
    uint32_t allowed = (edid_rates_mask != 0u) ? (edid_rates_mask & kAllSdpMask) : kAllSdpMask;
    if (allowed == 0u) allowed = 0x04u; /* Fallback 48kHz if SAD only listed non-SDP rates (88.2k/176.4k) */

    /* Exact match if req_rate is legal, <= cap, and permitted by EDID SAD mask */
    for (size_t i = 0; i < sizeof(kRates) / sizeof(kRates[0]); ++i) {
        if (kRates[i].rate == req_rate && kRates[i].rate <= cap && (allowed & kRates[i].bit) != 0u) {
            return req_rate;
        }
    }
    /* Otherwise pick highest legal permitted rate <= min(req_rate, cap) */
    uint32_t target = (req_rate <= cap) ? req_rate : cap;
    uint32_t best = 0u;
    for (size_t i = 0; i < sizeof(kRates) / sizeof(kRates[0]); ++i) {
        if (kRates[i].rate <= target && (allowed & kRates[i].bit) != 0u) {
            best = kRates[i].rate;
        }
    }
    if (best != 0u) return best;
    /* Fallback to lowest permitted rate <= cap (e.g. req=44100 on 48kHz-only sink -> 48000) */
    for (size_t i = 0; i < sizeof(kRates) / sizeof(kRates[0]); ++i) {
        if (kRates[i].rate <= cap && (allowed & kRates[i].bit) != 0u) {
            return kRates[i].rate;
        }
    }
    return 48000u;
}

void xr_audio_load_dp_edid_state(struct xr_audio_ctx *ctx) {
    if (!ctx) return;
    uint32_t max_rate = 192000u;
    uint32_t max_ch = XR_AUDIO_DP_MAX_CH;
    uint32_t max_bits = 24u;
    uint32_t rates_mask = 0u;
    bool has_explicit_max_rate = false;
    bool connected = true;
    bool audio_sink = true;
    bool present = false;

    const char *path = getenv("DIJUN_DP_AUDIO_STATE_PATH");
    if (!path || path[0] == '\0') path = XR_DP_AUDIO_STATE_DEFAULT;

    int fd = xr_open_reg_nofollow(path, O_RDONLY, 0);
    if (fd >= 0) {
        char buf[1024];
        ssize_t nr = xr_read_small_fd(fd, buf, sizeof(buf) - 1u);
        close(fd);
        if (nr > 0) {
            buf[nr] = '\0';
            present = true;
            char *saveptr = NULL;
            for (char *line = strtok_r(buf, "\r\n", &saveptr); line != NULL;
                 line = strtok_r(NULL, "\r\n", &saveptr)) {
                while (*line == ' ' || *line == '\t') ++line;
                if (*line == '#' || *line == '\0') continue;
                char *eq = strchr(line, '=');
                if (!eq) continue;
                *eq = '\0';
                char *v = eq + 1;
                while (*v == ' ' || *v == '\t') ++v;
                unsigned long lv = strtoul(v, NULL, 0);
                if (strcmp(line, "connected") == 0) {
                    connected = (lv != 0ul);
                } else if (strcmp(line, "audio_sink") == 0) {
                    audio_sink = (lv != 0ul);
                } else if (strcmp(line, "sample_rates_mask") == 0 || strcmp(line, "rates_mask") == 0) {
                    rates_mask = (uint32_t)(lv & 0x7Ful);
                } else if (strcmp(line, "max_rate") == 0 || strcmp(line, "max_sample_rate") == 0) {
                    if (lv >= 32000ul && lv <= 192000ul) {
                        max_rate = (uint32_t)lv;
                        has_explicit_max_rate = true;
                    }
                } else if (strcmp(line, "max_channels") == 0 || strcmp(line, "max_ch") == 0) {
                    if (lv >= 1ul && lv <= XR_AUDIO_DP_MAX_CH) max_ch = (uint32_t)lv;
                } else if (strcmp(line, "max_bits") == 0 || strcmp(line, "max_bit_width") == 0) {
                    if (lv == 16ul || lv == 20ul || lv == 24ul) max_bits = (uint32_t)lv;
                    else if (lv >= 24ul) max_bits = 24u;
                }
            }
            if (rates_mask != 0u && !has_explicit_max_rate) {
                /* Derive max_rate from real dijun_drm.c CEA-861 SAD sample_rates_mask=0x.. */
                max_rate = dp_select_supported_rate_masked(192000u, 192000u, rates_mask);
            }
            if (!connected || !audio_sink) {
                max_rate = 48000u;
                max_ch = 2u;
                max_bits = 16u;
                rates_mask = 0x04u;
            }
        }
    }

    pthread_mutex_lock(&ctx->profile_lock);
    ctx->dp_edid_present = present;
    ctx->dp_edid_connected = connected;
    ctx->dp_edid_audio_sink = audio_sink;
    ctx->dp_edid_rates_mask = rates_mask;
    ctx->dp_edid_max_rate_hz = max_rate;
    ctx->dp_edid_max_ch = max_ch;
    ctx->dp_edid_max_bits = max_bits;
    pthread_mutex_unlock(&ctx->profile_lock);
}

static void xr_audio_plan_dp_mi2s0_be(struct xr_audio_ctx *ctx,
                                      uint32_t req_rate, uint32_t req_bits, uint32_t req_ch,
                                      uint32_t *out_rate, uint32_t *out_bits,
                                      uint32_t *out_ch, uint32_t *out_pcm_fmt) {
    xr_audio_load_dp_edid_state(ctx);

    pthread_mutex_lock(&ctx->profile_lock);
    uint32_t edid_rate = ctx->dp_edid_max_rate_hz ? ctx->dp_edid_max_rate_hz : 192000u;
    uint32_t edid_mask = ctx->dp_edid_rates_mask;
    uint32_t edid_ch = ctx->dp_edid_max_ch ? ctx->dp_edid_max_ch : XR_AUDIO_DP_MAX_CH;
    uint32_t edid_bits = ctx->dp_edid_max_bits ? ctx->dp_edid_max_bits : 24u;
    pthread_mutex_unlock(&ctx->profile_lock);

    uint32_t eff_rate = dp_select_supported_rate_masked(req_rate, edid_rate, edid_mask);
    uint32_t eff_ch = (req_ch >= 1u) ? req_ch : 2u;
    if (eff_ch > edid_ch) eff_ch = edid_ch;
    if (eff_ch > XR_AUDIO_DP_MAX_CH) eff_ch = XR_AUDIO_DP_MAX_CH;

    /* CRITICAL KERNEL INVARIANT (dp_hw_ctrl_ops.c:L561-780):
     * dp_hw_ctrl ONLY accepts bit_width == 16 or 24; passing 32 falls into default: and
     * silently downgrades DP hardware to 16-bit! Therefore clamp BE bit_width <= 24 while
     * preserving S32_LE (1) or S24_3LE (4) pcm_fmt for 32/24-bit host PCM streams. */
    uint32_t be_bits = (req_bits >= 24u && edid_bits >= 24u) ? 24u : 16u;
    uint32_t pcm_fmt = TINYALSA_PCM_FORMAT_S16;
    if (be_bits == 24u) {
        pcm_fmt = (req_bits == 32u) ? TINYALSA_PCM_FORMAT_S32 : TINYALSA_PCM_FORMAT_S24_3LE;
    }

    if (out_rate) *out_rate = eff_rate;
    if (out_bits) *out_bits = be_bits;
    if (out_ch) *out_ch = eff_ch;
    if (out_pcm_fmt) *out_pcm_fmt = pcm_fmt;
}

int xr_audio_write_dp_mi2s0_kctl(struct xr_audio_ctx *ctx,
                                 uint32_t rate_hz, uint32_t bit_width,
                                 uint32_t channels, uint32_t pcm_fmt) {
    if (!ctx) return -EINVAL;
    uint32_t be_bits = (bit_width >= 24u) ? 24u : 16u;
    uint32_t eff_ch = (channels >= 1u && channels <= XR_AUDIO_DP_MAX_CH) ? channels : 2u;
    uint32_t eff_rate = (rate_hz >= 32000u && rate_hz <= 192000u) ? rate_hz : 48000u;

    /* CRITICAL OS4 libtinyalsav2.so ABI (disasm 0x941c/0x9528):
     * mixer_ctl_set_array copies count * sizeof(long) (4 * 8 = 32 bytes on LP64)! */
    long vals[4] = {
        (long)eff_rate,
        (long)be_bits,
        (long)eff_ch,
        (long)pcm_fmt,
    };

    int rc = 0;
    if (ctx->fn_mixer_open && ctx->fn_mixer_close && ctx->fn_mixer_get_ctl_by_name) {
        void *mixer = ctx->fn_mixer_open(0u);
        if (mixer) {
            void *ctl = ctx->fn_mixer_get_ctl_by_name(mixer, "FK_XR_MI2S0_RX");
            if (ctl) {
                if (ctx->fn_mixer_ctl_set_array) {
                    rc = ctx->fn_mixer_ctl_set_array(ctl, vals, 4u);
                } else if (ctx->fn_mixer_ctl_set_value) {
                    for (unsigned int i = 0u; i < 4u; ++i) {
                        int r = ctx->fn_mixer_ctl_set_value(ctl, i, (int)vals[i]);
                        if (r != 0 && rc == 0) rc = r;
                    }
                }
            } else {
                rc = -ENOENT;
            }
            ctx->fn_mixer_close(mixer);
        } else {
            rc = -ENODEV;
        }
    }

    pthread_mutex_lock(&ctx->profile_lock);
    for (size_t i = 0u; i < 4u; ++i) ctx->last_dp_mi2s0_cfg[i] = vals[i];
    ctx->dp_mi2s0_cfg_count++;
    pthread_mutex_unlock(&ctx->profile_lock);

    bridge_diag_logf("dp_mi2s0_be cfg=%u/%u/%u -> FK_XR_MI2S0_RX=[%ld,%ld,%ld,%ld] rc=%d",
                     rate_hz, bit_width, channels, vals[0], vals[1], vals[2], vals[3], rc);
    return rc;
}

int xr_audio_configure_dp_mi2s0_be(struct xr_audio_ctx *ctx,
                                   uint32_t req_rate, uint32_t req_bits, uint32_t req_ch,
                                   uint32_t *out_rate, uint32_t *out_bits,
                                   uint32_t *out_ch, uint32_t *out_pcm_fmt) {
    if (!ctx) return -EINVAL;
    uint32_t eff_rate = 48000u, be_bits = 16u, eff_ch = 2u, pcm_fmt = TINYALSA_PCM_FORMAT_S16;
    xr_audio_plan_dp_mi2s0_be(ctx, req_rate, req_bits, req_ch, &eff_rate, &be_bits, &eff_ch, &pcm_fmt);
    if (out_rate) *out_rate = eff_rate;
    if (out_bits) *out_bits = be_bits;
    if (out_ch) *out_ch = eff_ch;
    if (out_pcm_fmt) *out_pcm_fmt = pcm_fmt;
    return xr_audio_write_dp_mi2s0_kctl(ctx, eff_rate, be_bits, eff_ch, pcm_fmt);
}

static void trim_tail_ws(char *s) {
    if (!s) return;
    char *hash = strchr(s, '#');
    if (hash) *hash = '\0';
    size_t len = strlen(s);
    while (len > 0u && (s[len - 1u] == ' ' || s[len - 1u] == '\t' ||
                        s[len - 1u] == '\r' || s[len - 1u] == '\n')) {
        s[--len] = '\0';
    }
}

void xr_audio_reload_profile_conf(struct xr_audio_ctx *ctx, bool force) {
    if (!ctx) return;
    uint64_t now_ms = br_mono_ms();
    pthread_mutex_lock(&ctx->profile_lock);
    if (!force && ctx->profile_last_stat_ms != 0ull && now_ms >= ctx->profile_last_stat_ms &&
        (now_ms - ctx->profile_last_stat_ms) < 250ull) {
        pthread_mutex_unlock(&ctx->profile_lock);
        return;
    }
    ctx->profile_last_stat_ms = now_ms;
    bool was_present = ctx->profile_file_present;
    int64_t prev_sec = ctx->profile_mtime_sec;
    int64_t prev_nsec = ctx->profile_mtime_nsec;
    pthread_mutex_unlock(&ctx->profile_lock);

    const char *path = getenv("DIJUN_AUDIO_PROFILE_CONF");
    if (!path || path[0] == '\0') path = XR_AUDIO_PROFILE_CONF_DEFAULT;

    struct stat st;
    if (xr_stat_reg_nofollow(path, &st) != 0) {
        pthread_mutex_lock(&ctx->profile_lock);
        ctx->profile_file_present = false;
        pthread_mutex_unlock(&ctx->profile_lock);
        return;
    }
    int64_t ms = (int64_t)st.st_mtim.tv_sec;
    int64_t mn = (int64_t)st.st_mtim.tv_nsec;
    if (!force && was_present && ms == prev_sec && mn == prev_nsec) {
        return;
    }

    int fd = xr_open_reg_nofollow(path, O_RDONLY, 0);
    if (fd < 0) return;
    char buf[1024];
    ssize_t nr = xr_read_small_fd(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (nr <= 0) return;
    buf[nr] = '\0';

    pthread_mutex_lock(&ctx->profile_lock);
    char *saveptr = NULL;
    for (char *line = strtok_r(buf, "\r\n", &saveptr); line != NULL;
         line = strtok_r(NULL, "\r\n", &saveptr)) {
        while (*line == ' ' || *line == '\t') ++line;
        if (*line == '#' || *line == '\0') continue;
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq = '\0';
        char *k = line;
        char *v = eq + 1;
        trim_tail_ws(k);
        while (*v == ' ' || *v == '\t') ++v;
        trim_tail_ws(v);

        long lv = 0;
        if (strcmp(k, "speaker_full_power") == 0) {
            if (xr_parse_long_strict(v, &lv)) ctx->profile.speaker_full_power = (lv != 0l) ? 1u : 0u;
        } else if (strcmp(k, "outdoor_boost_200") == 0) {
            if (xr_parse_long_strict(v, &lv)) ctx->profile.outdoor_boost_200 = (lv != 0l) ? 1u : 0u;
        } else if (strcmp(k, "sound_mode") == 0) {
            if (strcmp(v, "spatial_dap") == 0 || strcmp(v, "1") == 0) {
                ctx->profile.sound_mode = DIJUN_SOUND_MODE_SPATIAL_DAP;
            } else {
                ctx->profile.sound_mode = DIJUN_SOUND_MODE_ORIGINAL;
            }
        } else if (strcmp(k, "auto_rotate_lr") == 0) {
            if (xr_parse_long_strict(v, &lv)) ctx->profile.auto_rotate_lr = (lv != 0l) ? 1u : 0u;
        } else if (strcmp(k, "rotation_deg") == 0) {
            if (xr_parse_long_strict(v, &lv) &&
                (lv == 0l || lv == 90l || lv == 180l || lv == 270l)) {
                ctx->profile.rotation_deg = (uint32_t)lv;
            }
        } else if (strcmp(k, "usb_dac_bit_perfect") == 0) {
            if (xr_parse_long_strict(v, &lv)) ctx->profile.usb_dac_bit_perfect = (lv != 0l) ? 1u : 0u;
        } else if (strcmp(k, "usb_dac_dop_dsd") == 0) {
            if (xr_parse_long_strict(v, &lv)) ctx->profile.usb_dac_dop_dsd = (lv != 0l) ? 1u : 0u;
        } else if (strcmp(k, "headset_mute_ramp_ms") == 0) {
            if (xr_parse_long_strict(v, &lv)) {
                if (lv < 0l) lv = 0l;
                if (lv > 100l) lv = 100l;
                ctx->profile.headset_mute_ramp_ms = (uint32_t)lv;
            }
        }
    }
    uint32_t smode = ctx->profile.sound_mode;
    ctx->profile_file_present = true;
    ctx->profile_mtime_sec = ms;
    ctx->profile_mtime_nsec = mn;
    xr_audio_compute_speaker_hw_gains_locked(ctx);
    pthread_mutex_unlock(&ctx->profile_lock);

    (void)xr_spatial_dap_set_mode(&ctx->spatial_dap, smode);
}

/* Inode-preserving write (O_WRONLY | O_CREAT | O_TRUNC, never unlink/rename) for DijunControl.hap */
void xr_audio_write_runtime_state(struct xr_audio_ctx *ctx) {
    if (!ctx) return;
    const char *path = getenv("DIJUN_AUDIO_RUNTIME_STATE");
    if (!path || path[0] == '\0') {
        if (ctx->mock_mode) return; /* Do not pollute /data/vendor on offline host */
        path = XR_AUDIO_RUNTIME_STATE_DEFAULT;
    }

    struct dijun_audio_profile_cfg p;
    xr_audio_get_profile(ctx, &p);

    struct dijun_usb_dac_state_resp dac;
    memset(&dac, 0, sizeof(dac));
    (void)xr_audio_get_usb_dac_state(ctx, &dac);

    char csdsp_preset[64];
    xr_audio_read_csdsp_preset_tag(csdsp_preset, sizeof(csdsp_preset));

    char out[1536];
    uint32_t cur_cm = __atomic_load_n(&ctx->call_mode, __ATOMIC_ACQUIRE);
    int n = snprintf(out, sizeof(out),
                     "speaker_full_power=%u\n"
                     "smartpa_protected=%u\n"
                     "dsp_hw_verified=%u\n"
                     "smartpa_mode_reason=%s\n"
                     "csdsp_preset=%s\n"
                     "dsp_mode_b=%d\n"
                     "dsp_mode_t=%d\n"
                     "dsp_pcm_src_dsp_b=%u\n"
                     "dsp_pcm_src_dsp_t=%u\n"
                     "dsp_live_calr_b=%d\n"
                     "dsp_live_calr_t=%d\n"
                     "dsp_calr_get_b=%d\n"
                     "dsp_calr_get_t=%d\n"
                     "dsp_calr_init_b=%d\n"
                     "dsp_calr_init_t=%d\n"
                     "calr_valid=%u\n"
                     "b_amp_gain=%u\n"
                     "t_amp_gain=%u\n"
                     "b_dig_vol=%u\n"
                     "t_dig_vol=%u\n"
                     "outdoor_boost_200=%u\n"
                     "sound_mode=%s\n"
                     "spatial_dap_engine=%u\n"
                     "auto_rotate_lr=%u\n"
                     "rotation_deg=%u\n"
                     "lr_swapped=%u\n"
                     "call_mode=%u\n"
                     "active_out_route=%u\n"
                     "active_in_route=%u\n"
                     "usb_dac_connected=%u\n"
                     "usb_dac_card=%d\n"
                     "usb_dac_name=%s\n"
                     "usb_dac_bit_perfect=%u\n"
                     "usb_dac_rate_hz=%u\n"
                     "usb_dac_bits=%u\n"
                     "usb_dac_dop_dsd=%u\n",
                     p.speaker_full_power,
                     ctx->smartpa_protected ? 1u : 0u,
                     ctx->dsp_hw_verified ? 1u : 0u,
                     ctx->smartpa_mode_reason[0] ? ctx->smartpa_mode_reason : "UNINIT",
                     csdsp_preset,
                     ctx->dsp_probe.dsp_mode_b,
                     ctx->dsp_probe.dsp_mode_t,
                     ctx->dsp_probe.pcm_src_dsp_b ? 1u : 0u,
                     ctx->dsp_probe.pcm_src_dsp_t ? 1u : 0u,
                     ctx->dsp_probe.live_calr_b,
                     ctx->dsp_probe.live_calr_t,
                     ctx->dsp_probe.calr_get_b,
                     ctx->dsp_probe.calr_get_t,
                     ctx->dsp_probe.calr_init_b,
                     ctx->dsp_probe.calr_init_t,
                     p.calr_valid,
                     p.active_b_amp_gain,
                     p.active_t_amp_gain,
                     p.active_b_dig_vol,
                     p.active_t_dig_vol,
                     p.outdoor_boost_200,
                     (p.sound_mode == DIJUN_SOUND_MODE_SPATIAL_DAP) ? "spatial_dap" : "original",
                     p.spatial_dap_engine_state,
                     p.auto_rotate_lr,
                     p.rotation_deg,
                     p.lr_swapped_active,
                     cur_cm,
                     ctx->active_out_route,
                     ctx->active_in_route,
                     dac.connected,
                     dac.card_idx,
                     dac.card_name[0] ? dac.card_name : "none",
                     dac.bit_perfect_active,
                     dac.active_rate_hz,
                     dac.active_bits,
                     dac.dop_dsd_active);
    if (n <= 0) return;

    int fd = xr_open_reg_nofollow(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) {
        size_t len = ((size_t)n < sizeof(out)) ? (size_t)n : (sizeof(out) - 1u);
        br_write_all(fd, out, len);
        close(fd);
    }
}

int xr_audio_init(struct xr_audio_ctx *ctx, bool mock_mode) {
    if (!ctx) return -EINVAL;
    memset(ctx, 0, sizeof(*ctx));
    xr_audio_reset_dsp_reprobe_state(ctx, true);
    pthread_mutex_init(&ctx->profile_lock, NULL);
    pthread_mutex_init(&ctx->cap_hw_lock, NULL);

    ctx->mock_mode = mock_mode;
    ctx->active_out_route = DIJUN_AUDIO_ROUTE_SPEAKER;
    ctx->active_in_route = DIJUN_AUDIO_ROUTE_BUILTIN_MIC;
    __atomic_store_n(&ctx->call_mode, DIJUN_AUDIO_MODE_NORMAL, __ATOMIC_RELEASE);
    ctx->voice_vol_q20 = 800000u;
    ctx->next_stream_id = 1u;
    ctx->dp_bit_exact_lpcm = true;
    ctx->dp_edid_max_rate_hz = 192000u;
    ctx->dp_edid_max_ch = XR_AUDIO_DP_MAX_CH;
    ctx->dp_edid_max_bits = 24u;
    ctx->usb_dac_caps.card_idx = -1;
    snprintf(ctx->loaded_route_xml, sizeof(ctx->loaded_route_xml), "none");

    /* Post-W48 safe full-power defaults */
    ctx->profile.speaker_full_power   = 1u;
    ctx->profile.outdoor_boost_200    = 0u;
    ctx->profile.sound_mode           = DIJUN_SOUND_MODE_ORIGINAL;
    ctx->profile.auto_rotate_lr       = 1u;
    ctx->profile.rotation_deg         = 0u;
    ctx->profile.usb_dac_bit_perfect  = 1u;
    ctx->profile.usb_dac_dop_dsd      = 1u;
    ctx->profile.headset_mute_ramp_ms = 15u;

    for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
        ctx->streams[i].shm_fd = -1;
        ctx->streams[i].evt_fd = -1;
        ctx->streams[i].usb_dac_card_idx = -1;
        ctx->streams[i].usb_dac_fd = -1;
        ctx->streams[i].usb_adc_card_idx = -1;
        ctx->streams[i].usb_adc_fd = -1;
    }

    (void)xr_spatial_dap_init(&ctx->spatial_dap, mock_mode);

    if (!mock_mode) {
        ctx->dl_tinyalsa = dlopen("libtinyalsav2.so", RTLD_NOW | RTLD_LOCAL);
        if (ctx->dl_tinyalsa) {
            ctx->fn_pcm_open      = dlsym(ctx->dl_tinyalsa, "pcm_open");
            ctx->fn_pcm_is_ready  = dlsym(ctx->dl_tinyalsa, "pcm_is_ready");
            ctx->fn_pcm_close     = dlsym(ctx->dl_tinyalsa, "pcm_close");
            ctx->fn_pcm_writei    = dlsym(ctx->dl_tinyalsa, "pcm_writei");
            ctx->fn_pcm_readi     = dlsym(ctx->dl_tinyalsa, "pcm_readi");
            ctx->fn_pcm_get_error = dlsym(ctx->dl_tinyalsa, "pcm_get_error");
            ctx->fn_pcm_prepare   = dlsym(ctx->dl_tinyalsa, "pcm_prepare");
            ctx->fn_mixer_open    = dlsym(ctx->dl_tinyalsa, "mixer_open");
            ctx->fn_mixer_close   = dlsym(ctx->dl_tinyalsa, "mixer_close");
            ctx->fn_mixer_get_ctl_by_name = dlsym(ctx->dl_tinyalsa, "mixer_get_ctl_by_name");
            ctx->fn_mixer_ctl_get_value   = dlsym(ctx->dl_tinyalsa, "mixer_ctl_get_value");
            ctx->fn_mixer_ctl_set_value   = dlsym(ctx->dl_tinyalsa, "mixer_ctl_set_value");
            ctx->fn_mixer_ctl_set_array   = dlsym(ctx->dl_tinyalsa, "mixer_ctl_set_array");
            ctx->fn_mixer_ctl_set_enum_by_string = dlsym(ctx->dl_tinyalsa, "mixer_ctl_set_enum_by_string");
            ctx->fn_mixer_ctl_get_enum_string    = dlsym(ctx->dl_tinyalsa, "mixer_ctl_get_enum_string");
            ctx->fn_mixer_ctl_get_num_enums      = dlsym(ctx->dl_tinyalsa, "mixer_ctl_get_num_enums");
        }

        ctx->dl_audioroute = dlopen("libaudioroute.so", RTLD_NOW | RTLD_LOCAL);
        if (ctx->dl_audioroute) {
            ctx->fn_ar_init             = dlsym(ctx->dl_audioroute, "audio_route_init");
            ctx->fn_ar_free             = dlsym(ctx->dl_audioroute, "audio_route_free");
            ctx->fn_ar_apply_and_update = dlsym(ctx->dl_audioroute, "audio_route_apply_and_update_path");
            ctx->fn_ar_reset_and_update = dlsym(ctx->dl_audioroute, "audio_route_reset_and_update_path");
            (void)xr_audio_load_route_xml(ctx, XR_AUDIO_ROUTE_XML_ODM, XR_AUDIO_ROUTE_XML_VENDOR);
        }

        load_persist_smartpa_calr_once(ctx);
        /* Verify real CS35L43 Halo DSP hardware state AFTER tinyalsa & audio_route init */
        refresh_smartpa_status(ctx);
    } else {
        /* In host mock_mode, simulate verified ALSA DSP kcontrols only when caller explicitly
         * sets smartpa_protected = true AND provides valid [6500..14000] persist CAL_R. */
        ctx->dsp_hw_verified = true;
    }

    load_persist_smartpa_calr_once(ctx);
    xr_audio_reload_profile_conf(ctx, true);
    xr_audio_compute_speaker_hw_gains(ctx);

    const char *dac_root = getenv("DIJUN_USB_DAC_SYSROOT");
    if (!mock_mode || (dac_root && dac_root[0] != '\0')) {
        (void)xr_usb_dac_probe_caps(dac_root, &ctx->usb_dac_caps);
    }

    (void)xr_btaudio_offload_init(&ctx->bt_offload, mock_mode);
    (void)xr_btaudio_lhdcv5_init(&ctx->bt_lhdcv5, mock_mode);
    ctx->initialized = true;
    xr_audio_write_runtime_state(ctx);
#if defined(DIJUN_DEV_TAP) && (DIJUN_DEV_TAP != 0)
    if (!mock_mode || getenv("UNIODECK_AUDIO_TAP_SOCK") != NULL) {
        (void)uniodeck_audio_tap_start();
    }
#endif
    bridge_diag_logf("xr_audio_init mock=%d xml=%s ar_ok=%d tinyalsa=%d smartpa=%d calr=%d gain=%u/%u",
                     (int)mock_mode, ctx->loaded_route_xml, ctx->ar_handle != NULL ? 1 : 0,
                     ctx->fn_pcm_open != NULL ? 1 : 0, (int)ctx->smartpa_protected,
                     (int)__atomic_load_n(&ctx->calr_valid, __ATOMIC_ACQUIRE),
                     ctx->eff_b_amp_gain, ctx->eff_t_amp_gain);
    return 0;
}

void xr_audio_deinit(struct xr_audio_ctx *ctx) {
    if (!ctx || !ctx->initialized) return;
#if defined(DIJUN_DEV_TAP) && (DIJUN_DEV_TAP != 0)
    uniodeck_audio_tap_shutdown();
#endif
    xr_audio_reset_dsp_reprobe_state(ctx, true);
    for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
        if (ctx->streams[i].in_use) {
            (void)xr_audio_close_stream(ctx, ctx->streams[i].stream_id);
        }
    }
    if (ctx->incall_tx_pcm && ctx->fn_pcm_close) {
        ctx->fn_pcm_close(ctx->incall_tx_pcm);
        ctx->incall_tx_pcm = NULL;
    }
    if (ctx->incall_rx_pcm && ctx->fn_pcm_close) {
        ctx->fn_pcm_close(ctx->incall_rx_pcm);
        ctx->incall_rx_pcm = NULL;
    }
    if (ctx->aidl_incall_active) {
        (void)xr_bndk_switch_audio_mode(ctx, DIJUN_AUDIO_MODE_NORMAL);
        (void)xr_bndk_reset_telephony_patch(ctx);
        ctx->aidl_incall_active = false;
    }
    xr_bndk_release(ctx);
    xr_btaudio_offload_deinit(&ctx->bt_offload, ctx);
    xr_btaudio_lhdcv5_deinit(&ctx->bt_lhdcv5);
    xr_spatial_dap_deinit(&ctx->spatial_dap);
    if (ctx->ar_handle && ctx->fn_ar_free) {
        ctx->fn_ar_free(ctx->ar_handle);
        ctx->ar_handle = NULL;
    }
    if (ctx->dl_audioroute) { dlclose(ctx->dl_audioroute); ctx->dl_audioroute = NULL; }
    if (ctx->dl_tinyalsa)   { dlclose(ctx->dl_tinyalsa);   ctx->dl_tinyalsa = NULL; }
    if (ctx->dl_crussp)     { dlclose(ctx->dl_crussp);     ctx->dl_crussp = NULL; }
    if (ctx->dl_binder_ndk) { dlclose(ctx->dl_binder_ndk); ctx->dl_binder_ndk = NULL; }
    pthread_mutex_destroy(&ctx->cap_hw_lock);
    pthread_mutex_destroy(&ctx->profile_lock);
    ctx->initialized = false;
}

void xr_audio_get_status(struct xr_audio_ctx *ctx, struct dijun_audio_status_resp *out) {
    memset(out, 0, sizeof(*out));
    if (!ctx || !ctx->initialized) return;
    refresh_smartpa_status(ctx);
    out->backend_ready = 1u;
    out->smartpa_protected = ctx->smartpa_protected ? 1u : 0u;
    out->capture_ready = 1u;
    out->call_mode = __atomic_load_n(&ctx->call_mode, __ATOMIC_ACQUIRE);
    out->active_out_route = ctx->active_out_route;
    out->active_in_route = ctx->active_in_route;
    out->fk_incall_active = ctx->fk_incall_active ? 1u : 0u;
    out->mic_muted = __atomic_load_n(&ctx->mic_muted, __ATOMIC_ACQUIRE) ? 1u : 0u;
}

static struct xr_audio_stream *find_stream(struct xr_audio_ctx *ctx, uint32_t stream_id) {
    if (!ctx || stream_id == 0) return NULL;
    for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
        if (ctx->streams[i].in_use && ctx->streams[i].stream_id == stream_id)
            return &ctx->streams[i];
    }
    return NULL;
}

static uint32_t round_pow2_frames(uint32_t f) {
    if (f < 512u) f = DIJUN_AUDIO_DEFAULT_RING_FRAMES;
    if (f > 65536u) f = 65536u;
    uint32_t p = 512u;
    while (p < f) p <<= 1;
    return p;
}

static int xr_usb_adc_open_capture(const char *sysroot,
                                   int32_t card_idx,
                                   uint32_t req_rate,
                                   uint32_t req_ch,
                                   uint32_t req_bits,
                                   int *out_fd,
                                   uint32_t *out_hw_rate,
                                   uint32_t *out_hw_ch,
                                   uint32_t *out_hw_bits) {
    if (card_idx < 1 || card_idx > 31 || !out_fd) return -EINVAL;
    *out_fd = -1;
    char dev_path[PATH_MAX];
    int pn = 0;
    if (!sysroot || !sysroot[0] || strcmp(sysroot, "/") == 0) {
        pn = snprintf(dev_path, sizeof(dev_path), "/dev/snd/pcmC%dD0c", card_idx);
    } else {
        size_t slen = strlen(sysroot);
        while (slen > 1u && sysroot[slen - 1u] == '/') slen--;
        pn = snprintf(dev_path, sizeof(dev_path), "%.*s/dev/snd/pcmC%dD0c", (int)slen, sysroot, card_idx);
    }
    if (pn <= 0 || (size_t)pn >= sizeof(dev_path)) return -ENAMETOOLONG;

    char leaf[256];
    int dfd = xr_open_parent_opath(dev_path, leaf, sizeof(leaf));
    if (dfd < 0) return dfd;
    int fd = openat(dfd, leaf, O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        fd = openat(dfd, leaf, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    }
    int open_err = (fd < 0) ? -errno : 0;
    close(dfd);
    if (fd < 0) return open_err ? open_err : -ENOENT;

    struct stat st;
    if (fstat(fd, &st) != 0) {
        int e = -errno;
        close(fd);
        return e ? e : -EIO;
    }
    uint32_t norm_bits = (req_bits == 24u || req_bits == 32u) ? req_bits : 16u;
    if (S_ISREG(st.st_mode)) {
        /* Regular mock PCM capture file under offline sysroot */
        if (out_hw_rate) *out_hw_rate = req_rate;
        if (out_hw_ch)   *out_hw_ch   = (req_ch >= 1u && req_ch <= XR_AUDIO_CAP_MAX_CH) ? req_ch : 2u;
        if (out_hw_bits) *out_hw_bits = norm_bits;
        *out_fd = fd;
        return 0;
    }
    if (!S_ISCHR(st.st_mode)) {
        /* Reject FIFOs, directories, sockets immediately */
        close(fd);
        return -EINVAL;
    }
#ifdef __linux__
    const uint32_t try_rates[3] = { req_rate, 48000u, 44100u };
    const uint32_t try_chs[3]   = {
        (req_ch >= 1u && req_ch <= XR_AUDIO_CAP_MAX_CH) ? req_ch : 2u,
        (req_ch == 2u) ? 1u : 2u,
        1u
    };
    struct { uint32_t alsa_fmt; uint32_t bits; } try_fmts[3] = {
        { DIJUN_ALSA_FMT_S16_LE,  16u },
        { DIJUN_ALSA_FMT_S24_3LE, 24u },
        { DIJUN_ALSA_FMT_S32_LE,  32u },
    };
    if (norm_bits == 24u) {
        try_fmts[0].alsa_fmt = DIJUN_ALSA_FMT_S24_3LE; try_fmts[0].bits = 24u;
        try_fmts[1].alsa_fmt = DIJUN_ALSA_FMT_S32_LE;  try_fmts[1].bits = 32u;
        try_fmts[2].alsa_fmt = DIJUN_ALSA_FMT_S16_LE;  try_fmts[2].bits = 16u;
    } else if (norm_bits == 32u) {
        try_fmts[0].alsa_fmt = DIJUN_ALSA_FMT_S32_LE;  try_fmts[0].bits = 32u;
        try_fmts[1].alsa_fmt = DIJUN_ALSA_FMT_S24_3LE; try_fmts[1].bits = 24u;
        try_fmts[2].alsa_fmt = DIJUN_ALSA_FMT_S16_LE;  try_fmts[2].bits = 16u;
    }
    for (size_t ri = 0; ri < 3u; ri++) {
        for (size_t ci = 0; ci < 3u; ci++) {
            if (ci > 0u && try_chs[ci] == try_chs[ci - 1u]) continue;
            if (ci == 2u && try_chs[2] == try_chs[0]) continue;
            for (size_t fi = 0; fi < 3u; fi++) {
                struct snd_pcm_hw_params hwp;
                memset(&hwp, 0, sizeof(hwp));
                for (int i = SNDRV_PCM_HW_PARAM_FIRST_MASK; i <= SNDRV_PCM_HW_PARAM_LAST_MASK; i++) {
                    memset(hwp.masks[i - SNDRV_PCM_HW_PARAM_FIRST_MASK].bits, 0xFF,
                           sizeof(struct snd_mask));
                }
                for (int i = SNDRV_PCM_HW_PARAM_FIRST_INTERVAL; i <= SNDRV_PCM_HW_PARAM_LAST_INTERVAL; i++) {
                    hwp.intervals[i - SNDRV_PCM_HW_PARAM_FIRST_INTERVAL].min = 0u;
                    hwp.intervals[i - SNDRV_PCM_HW_PARAM_FIRST_INTERVAL].max = UINT_MAX;
                }
                hwp.rmask = ~0u;
                hwp.info = ~0u;
                struct snd_mask *ma = &hwp.masks[SNDRV_PCM_HW_PARAM_ACCESS - SNDRV_PCM_HW_PARAM_FIRST_MASK];
                memset(ma, 0, sizeof(*ma));
                ma->bits[SNDRV_PCM_ACCESS_RW_INTERLEAVED >> 5] |= (1u << (SNDRV_PCM_ACCESS_RW_INTERLEAVED & 31u));
                struct snd_mask *mf = &hwp.masks[SNDRV_PCM_HW_PARAM_FORMAT - SNDRV_PCM_HW_PARAM_FIRST_MASK];
                memset(mf, 0, sizeof(*mf));
                mf->bits[try_fmts[fi].alsa_fmt >> 5] |= (1u << (try_fmts[fi].alsa_fmt & 31u));

                uint32_t r = try_rates[ri];
                uint32_t c = try_chs[ci];
                uint32_t pframes = r / 50u;
                if (pframes < 128u) pframes = 128u;
                struct snd_interval *ic = &hwp.intervals[SNDRV_PCM_HW_PARAM_CHANNELS - SNDRV_PCM_HW_PARAM_FIRST_INTERVAL];
                ic->min = c; ic->max = c; ic->integer = 1u;
                struct snd_interval *ir = &hwp.intervals[SNDRV_PCM_HW_PARAM_RATE - SNDRV_PCM_HW_PARAM_FIRST_INTERVAL];
                ir->min = r; ir->max = r; ir->integer = 1u;
                struct snd_interval *ip = &hwp.intervals[SNDRV_PCM_HW_PARAM_PERIOD_SIZE - SNDRV_PCM_HW_PARAM_FIRST_INTERVAL];
                ip->min = pframes; ip->max = pframes; ip->integer = 1u;
                struct snd_interval *in = &hwp.intervals[SNDRV_PCM_HW_PARAM_PERIODS - SNDRV_PCM_HW_PARAM_FIRST_INTERVAL];
                in->min = 4u; in->max = 4u; in->integer = 1u;

                if (ioctl(fd, SNDRV_PCM_IOCTL_HW_PARAMS, &hwp) == 0 &&
                    ioctl(fd, SNDRV_PCM_IOCTL_PREPARE) == 0) {
                    if (out_hw_rate) *out_hw_rate = r;
                    if (out_hw_ch)   *out_hw_ch   = c;
                    if (out_hw_bits) *out_hw_bits = try_fmts[fi].bits;
                    *out_fd = fd;
                    return 0;
                }
            }
        }
    }
#endif
    close(fd);
    return -ENODEV;
}

static uint32_t xr_cap_decim_ratio(uint32_t hw_rate, uint32_t out_rate) {
    if (out_rate == 0u || hw_rate <= out_rate || (hw_rate % out_rate) != 0u) return 1u;
    uint32_t r = hw_rate / out_rate;
    return (r >= 2u && r <= 6u) ? r : 1u;
}

static size_t xr_cap_fallback_rates(uint32_t orig_rate, uint32_t out_rates[2]) {
    size_t n = 0u;
    if (xr_cap_decim_ratio(48000u, orig_rate) > 1u) {
        out_rates[n++] = 48000u;
    }
    if (xr_cap_decim_ratio(16000u, orig_rate) > 1u) {
        out_rates[n++] = 16000u;
    }
    return n;
}

static void xr_cap_decim_reset(struct dijun_src48_state *st,
                               uint32_t hw_rate,
                               uint32_t out_rate,
                               uint32_t channels) {
    if (!st) return;
    if (channels < 1u || channels > XR_AUDIO_CAP_MAX_CH) channels = 1u;
    st->in_rate = hw_rate;
    st->out_rate = out_rate;
    st->channels = channels;
    st->initialized = true;
    st->phase = 0.0;
    for (int k = 0; k < 4; k++) {
        st->hist[k][0] = 0.0;
        st->hist[k][1] = 0.0;
    }
    st->z1_aa1[0] = 0.0; st->z2_aa1[0] = 0.0;
    st->z1_aa1[1] = 0.0; st->z2_aa1[1] = 0.0;
    st->z1_aa2[0] = 0.0; st->z2_aa2[0] = 0.0;
    st->z1_aa2[1] = 0.0; st->z2_aa2[1] = 0.0;
    if (hw_rate > out_rate && out_rate > 0u) {
        double fc = 0.43 * (double)out_rate;
        dijun_biquad_calc_bw2_lpf(fc, hw_rate, &st->aa_lpf);
    } else {
        st->aa_lpf.b0 = 1.0;
        st->aa_lpf.b1 = 0.0;
        st->aa_lpf.b2 = 0.0;
        st->aa_lpf.a1 = 0.0;
        st->aa_lpf.a2 = 0.0;
    }
}

/* Zero-heap 4th-order Butterworth anti-aliasing LPF + exact integer decimation (6:1 / 3:1 / 2:1)
 * for 1..4 capture channels. Channels 0..1 use st->z{1,2}_aa{1,2}; channels 2..3 use st->hist[0..3]
 * (strictly typed double fields, zero aliasing UB, zero heap allocations). */
static uint32_t xr_cap_decim_s16(struct dijun_src48_state *st,
                                 uint32_t *io_phase,
                                 const int16_t *in_s16,
                                 uint32_t in_frames,
                                 int16_t *out_s16,
                                 uint32_t out_cap_frames,
                                 uint32_t hw_rate,
                                 uint32_t out_rate,
                                 uint32_t channels) {
    if (!st || !in_s16 || !out_s16 || in_frames == 0u || out_cap_frames == 0u ||
        channels < 1u || channels > XR_AUDIO_CAP_MAX_CH) {
        return 0u;
    }
    uint32_t ratio = xr_cap_decim_ratio(hw_rate, out_rate);
    if (ratio <= 1u) {
        uint32_t n = (in_frames < out_cap_frames) ? in_frames : out_cap_frames;
        memcpy(out_s16, in_s16, (size_t)n * channels * sizeof(int16_t));
        return n;
    }
    if (!st->initialized || st->in_rate != hw_rate || st->out_rate != out_rate ||
        st->channels != channels) {
        xr_cap_decim_reset(st, hw_rate, out_rate, channels);
        if (io_phase) *io_phase = 0u;
    }

    const struct dijun_biquad_coeff aa = st->aa_lpf;
    uint32_t ph = io_phase ? (*io_phase % ratio) : 0u;
    uint32_t produced = 0u;

    for (uint32_t f = 0u; f < in_frames; f++) {
        bool emit = (ph == (ratio - 1u)) && (produced < out_cap_frames);
        for (uint32_t c = 0u; c < channels; c++) {
            double *pz1_1 = (c < 2u) ? &st->z1_aa1[c] : &st->hist[0][c - 2u];
            double *pz2_1 = (c < 2u) ? &st->z2_aa1[c] : &st->hist[1][c - 2u];
            double *pz1_2 = (c < 2u) ? &st->z1_aa2[c] : &st->hist[2][c - 2u];
            double *pz2_2 = (c < 2u) ? &st->z2_aa2[c] : &st->hist[3][c - 2u];

            double x = (double)in_s16[(size_t)f * channels + c];
            double y1 = aa.b0 * x + *pz1_1;
            *pz1_1 = dijun_dsp_ftz_d(aa.b1 * x - aa.a1 * y1 + *pz2_1);
            *pz2_1 = dijun_dsp_ftz_d(aa.b2 * x - aa.a2 * y1);

            double y2 = aa.b0 * y1 + *pz1_2;
            *pz1_2 = dijun_dsp_ftz_d(aa.b1 * y1 - aa.a1 * y2 + *pz2_2);
            *pz2_2 = dijun_dsp_ftz_d(aa.b2 * y1 - aa.a2 * y2);

            if (emit) {
                if (y2 > 32767.0) y2 = 32767.0;
                if (y2 < -32768.0) y2 = -32768.0;
                int32_t vi = (int32_t)(y2 >= 0.0 ? (y2 + 0.5) : (y2 - 0.5));
                if (vi > 32767) vi = 32767;
                if (vi < -32768) vi = -32768;
                out_s16[(size_t)produced * channels + c] = (int16_t)vi;
            }
        }
        if (ph == (ratio - 1u)) {
            ph = 0u;
            if (emit) produced++;
        } else {
            ph++;
        }
    }
    if (io_phase) *io_phase = ph;
    return produced;
}

int xr_audio_open_stream(struct xr_audio_ctx *ctx, bool is_capture,
                         const struct dijun_audio_open_req *req,
                         struct dijun_audio_open_resp *resp,
                         int *out_dup_shm_fd, int *out_dup_evt_fd) {
    if (!ctx || !ctx->initialized || !req || !resp || !out_dup_shm_fd || !out_dup_evt_fd)
        return -EINVAL;

    uint32_t req_route = (!is_capture && req->initial_route >= 1u && req->initial_route < 100u)
                             ? req->initial_route
                             : ctx->active_out_route;
    bool explicit_non_usb_out = (!is_capture && req->initial_route >= 1u && req->initial_route < 100u &&
                                 req->initial_route != DIJUN_AUDIO_ROUTE_USB_HEADSET);
    bool want_usb_bp = (!is_capture) && (!explicit_non_usb_out) &&
                       ((req->stream_flags & DIJUN_AUDIO_FLAG_USB_BIT_PERFECT) != 0u ||
                        (req_route == DIJUN_AUDIO_ROUTE_USB_HEADSET && ctx->profile.usb_dac_bit_perfect != 0u));
    bool want_dp_be = (!is_capture) && (req_route == DIJUN_AUDIO_ROUTE_DP_AUX) &&
                      ((req->stream_flags & DIJUN_AUDIO_FLAG_DP_BIT_EXACT) != 0u);

    bool is_incall_rec = is_capture && ((req->stream_flags & DIJUN_AUDIO_FLAG_INCALL_REC) != 0u);
    /* BUG-AUD-1D/1E: Accept 8k..384k on ALL render routes (resampled to 48kHz when !bit_perfect).
     * MOD10 10.2: Allow 1..4 mic channels on regular capture.
     * MOD11-W5: Allow 1..8 channels on DP-1 MI2S0 bit-exact render streams. */
    bool ch_ok = is_capture
                     ? (is_incall_rec ? (req->channels == 1u || req->channels == 2u)
                                      : (req->channels >= 1u && req->channels <= XR_AUDIO_CAP_MAX_CH))
                     : (want_dp_be ? (req->channels >= 1u && req->channels <= XR_AUDIO_DP_MAX_CH)
                                   : (req->channels == 1u || req->channels == 2u));
    if (!xr_audio_rate_supported(req->sample_rate, !is_capture) || !ch_ok) {
        return -ENOTSUP;
    }

    uint32_t req_bits = (req->bit_width == 0u) ? 16u : req->bit_width;
    if (req_bits != 16u && req_bits != 24u && req_bits != 32u) {
        return -ENOTSUP;
    }

    struct xr_audio_stream *slot = NULL;
    for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
        if (!ctx->streams[i].in_use) {
            slot = &ctx->streams[i];
            break;
        }
    }
    if (!slot) return -ENOSPC;

    refresh_smartpa_status(ctx);
    xr_audio_reload_profile_conf(ctx, false);

    /* Probe external USB DAC if Bit-Perfect requested or routed to USB headset */
    bool bit_perfect = false;
    struct xr_usb_dac_hw_plan dac_plan;
    memset(&dac_plan, 0, sizeof(dac_plan));
    dac_plan.card_idx = -1;

    if (want_usb_bp) {
        const char *dac_root = getenv("DIJUN_USB_DAC_SYSROOT");
        struct xr_usb_dac_caps caps;
        memset(&caps, 0, sizeof(caps));
        caps.card_idx = -1;
        if (xr_usb_dac_probe_caps(dac_root, &caps) == 0 && caps.connected) {
            pthread_mutex_lock(&ctx->profile_lock);
            ctx->usb_dac_caps = caps;
            bool dop_en = (ctx->profile.usb_dac_dop_dsd != 0u) ||
                          ((req->stream_flags & DIJUN_AUDIO_FLAG_USB_DOP_DSD) != 0u);
            pthread_mutex_unlock(&ctx->profile_lock);
            if (xr_usb_dac_plan_hw_params(&caps, req->sample_rate, req->channels, req_bits,
                                          true, dop_en, &dac_plan) == 0 &&
                dac_plan.bit_perfect) {
                bit_perfect = true;
            }
        }
    }

    /* BUG-USB-2C: Probe external USB headset microphone (pcmC<N>D0c) when routed to USB_MIC(104) */
    uint32_t eff_in_route = (is_capture && req->initial_route >= 100u)
                                ? req->initial_route
                                : ctx->active_in_route;
    int32_t usb_adc_card = -1;
    if (is_capture && !is_incall_rec && eff_in_route == DIJUN_AUDIO_ROUTE_USB_MIC) {
        const char *dac_root = getenv("DIJUN_USB_DAC_SYSROOT");
        struct xr_usb_dac_caps ucaps;
        memset(&ucaps, 0, sizeof(ucaps));
        ucaps.card_idx = -1;
        if (xr_usb_dac_probe_caps(dac_root, &ucaps) == 0 && ucaps.connected && ucaps.card_idx >= 1) {
            usb_adc_card = ucaps.card_idx;
        }
    }

    bool is_dp_out = (!is_capture) && (req_route == DIJUN_AUDIO_ROUTE_DP_AUX) && (!bit_perfect);
    bool dp_bit_exact = false;
    uint32_t dp_be_rate = req->sample_rate;
    uint32_t dp_be_bits = 16u;
    uint32_t dp_be_ch = req->channels;
    uint32_t dp_be_fmt = TINYALSA_PCM_FORMAT_S16;
    if (is_dp_out) {
        refresh_dp_audio_policy_if_changed(ctx, true);
        pthread_mutex_lock(&ctx->profile_lock);
        bool pol_be = ctx->dp_bit_exact_lpcm;
        pthread_mutex_unlock(&ctx->profile_lock);

        uint32_t plan_bits = (want_dp_be && pol_be) ? req_bits : 16u;
        xr_audio_plan_dp_mi2s0_be(ctx, req->sample_rate, plan_bits, req->channels,
                                  &dp_be_rate, &dp_be_bits, &dp_be_ch, &dp_be_fmt);
        if (want_dp_be && pol_be && dp_be_rate == req->sample_rate) {
            dp_bit_exact = true;
        } else {
            /* Rate mismatch or non-bit-exact policy:
             * - >2ch cannot bit-exact pass through at mismatched rate and cannot stereo-SRC -> reject -ENOTSUP
             *   so audio_server cleanly negotiates a sink-supported rate (prevents 2x/4x slow-motion audio!).
             * - <=2ch cleanly falls back to PATH B stereo SRC (req->sample_rate -> dp_be_rate, S16_LE). */
            if (req->channels > 2u) {
                return -ENOTSUP;
            }
            dp_bit_exact = false;
            dp_be_bits = 16u;
            dp_be_ch = (req->channels <= dp_be_ch) ? req->channels : dp_be_ch;
            if (dp_be_ch < 1u) dp_be_ch = 2u;
            dp_be_fmt = TINYALSA_PCM_FORMAT_S16;
        }
    }

    uint32_t cap_frames = round_pow2_frames(req->ring_frames);
    uint32_t eff_ch = is_dp_out ? dp_be_ch : req->channels;
    uint32_t eff_bits = bit_perfect
                            ? dac_plan.bit_width
                            : (dp_bit_exact
                                   ? ((dp_be_fmt == TINYALSA_PCM_FORMAT_S32)
                                          ? 32u
                                          : ((dp_be_fmt == TINYALSA_PCM_FORMAT_S24_3LE) ? 24u : 16u))
                                   : ((is_capture && !is_incall_rec) ? req_bits : 16u));
    uint32_t bpf = bit_perfect ? dac_plan.bytes_per_frame
                               : (eff_ch * (eff_bits / 8u));
    /* BUG-AUD-1D: On non-USB/non-DP card0 XR_media1/XR_ull, Hi-Res >48kHz runs hardware at 48000 Hz.
     * MOD11-W5: On DP-1 MI2S0, hardware rate ALWAYS tracks negotiated dp_be_rate (exact match in bit-exact
     * mode, or clean SRC target in stereo fallback mode). */
    uint32_t hw_rate = bit_perfect
                           ? dac_plan.rate_hz
                           : (is_dp_out
                                  ? dp_be_rate
                                  : ((!is_capture && req->sample_rate > 48000u) ? 48000u : req->sample_rate));
    size_t shm_bytes = DIJUN_AUDIO_SHM_HEADER_BYTES + (size_t)cap_frames * bpf;

    int shm_fd = memfd_create(is_capture ? "dijun_aud_cap" : "dijun_aud_ren", MFD_CLOEXEC);
    if (shm_fd < 0) return -errno;
    if (ftruncate(shm_fd, (off_t)shm_bytes) != 0) {
        int e = -errno;
        close(shm_fd);
        return e;
    }

    struct dijun_audio_shm_ring *ring = mmap(NULL, shm_bytes, PROT_READ | PROT_WRITE,
                                             MAP_SHARED, shm_fd, 0);
    if (ring == MAP_FAILED) {
        int e = -errno;
        close(shm_fd);
        return e;
    }

    int evt_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (evt_fd < 0) {
        int e = -errno;
        munmap(ring, shm_bytes);
        close(shm_fd);
        return e;
    }

    int dup_shm = fcntl(shm_fd, F_DUPFD_CLOEXEC, 0);
    int dup_evt = fcntl(evt_fd, F_DUPFD_CLOEXEC, 0);
    if (dup_shm < 0 || dup_evt < 0) {
        if (dup_shm >= 0) close(dup_shm);
        if (dup_evt >= 0) close(dup_evt);
        close(evt_fd);
        munmap(ring, shm_bytes);
        close(shm_fd);
        return -EMFILE;
    }

    bool low_lat = (req->stream_flags & DIJUN_AUDIO_FLAG_LOW_LATENCY) != 0u;
    bool is_mch = (!is_capture) && ((req->stream_flags & DIJUN_AUDIO_FLAG_MULTICHANNEL) != 0u);
    bool is_voice_comm = is_capture && ((req->stream_flags & DIJUN_AUDIO_FLAG_VOICE_COMM) != 0u);
    uint32_t flags = is_mch ? DIJUN_AUDIO_FLAG_MULTICHANNEL
                            : (low_lat ? DIJUN_AUDIO_FLAG_LOW_LATENCY : DIJUN_AUDIO_FLAG_PRIMARY);
    if (is_incall_rec) {
        flags |= DIJUN_AUDIO_FLAG_INCALL_REC | DIJUN_AUDIO_FLAG_INCALL_SILENT;
    } else if (is_voice_comm) {
        flags |= DIJUN_AUDIO_FLAG_VOICE_COMM;
    }
    if (bit_perfect) {
        flags |= DIJUN_AUDIO_FLAG_USB_BIT_PERFECT;
        if (dac_plan.dop_dsd_rate != 0u) flags |= DIJUN_AUDIO_FLAG_USB_DOP_DSD;
    }
    if (dp_bit_exact) {
        flags |= DIJUN_AUDIO_FLAG_DP_BIT_EXACT;
    }
    if ((req->stream_flags & DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP) != 0u) {
        flags |= DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP;
    }
    if (ctx->smartpa_protected && __atomic_load_n(&ctx->calr_valid, __ATOMIC_ACQUIRE)) flags |= DIJUN_AUDIO_FLAG_SMARTPA_OK;
    else if (!is_capture && !bit_perfect && !dp_bit_exact) flags |= DIJUN_AUDIO_FLAG_LIMITER_12DB;

    uint32_t cm = __atomic_load_n(&ctx->call_mode, __ATOMIC_ACQUIRE);
    uint32_t fe_cands[XR_AUDIO_PLAYBACK_FE_SLOTS];
    size_t fe_cand_cnt = 0u;
    uint32_t pcm_dev = 0u;
    if (bit_perfect) {
        pcm_dev = XR_AUDIO_PCM_DEV_USB_DAC_BASE + (uint32_t)dac_plan.card_idx;
    } else if (usb_adc_card >= 1) {
        pcm_dev = XR_AUDIO_PCM_DEV_USB_DAC_BASE + (uint32_t)usb_adc_card;
    } else if (is_capture) {
        pcm_dev = xr_audio_select_pcm_device(true, req->stream_flags, cm);
    } else {
        if (req->initial_route >= 1u && req->initial_route < 100u) {
            ctx->active_out_route = req->initial_route;
        }
        fe_cand_cnt = xr_audio_build_playback_fe_candidates(req->stream_flags,
                                                            ctx->active_out_route, fe_cands);
        bool found_free_fe = false;
        for (size_t k = 0; k < fe_cand_cnt; k++) {
            if (!xr_audio_playback_fe_in_use(ctx, fe_cands[k], NULL, false)) {
                pcm_dev = fe_cands[k];
                found_free_fe = true;
                break;
            }
        }
        if (!found_free_fe) {
            close(dup_shm);
            close(dup_evt);
            close(evt_fd);
            munmap(ring, shm_bytes);
            close(shm_fd);
            return -EBUSY;
        }
    }

    if (is_incall_rec) {
        apply_incall_rec_route(ctx);
    } else if (is_capture) {
        if (req->initial_route >= 100u) ctx->active_in_route = req->initial_route;
        if (!ctx->aidl_incall_active && usb_adc_card < 1) {
            bool want_voice_in = is_voice_comm || (cm == DIJUN_AUDIO_MODE_IN_COMMUNICATION);
            apply_xml_route_in(ctx, in_route_to_xml_path(ctx->active_in_route, want_voice_in),
                               in_route_to_dev_path(ctx->active_in_route));
        }
    } else {
        if (req->initial_route >= 1u && req->initial_route < 100u) {
            ctx->active_out_route = req->initial_route;
        }
        if (!bit_perfect && ctx->mock_mode) {
            const char *uc = out_route_to_xml_path_for_dev(ctx->active_out_route, pcm_dev, false);
            if (!ctx->aidl_incall_active) {
                apply_xml_route_out_for_fe(ctx, pcm_dev, uc,
                                           out_route_to_dev_path(ctx->active_out_route));
            } else {
                apply_fe_only_xml_route_out(ctx, pcm_dev, uc);
            }
        }
    }

    void *hw_pcm = NULL;
    int usb_dac_fd = -1;
    int usb_adc_fd = -1;
    uint32_t usb_adc_hw_rate = req->sample_rate;
    uint32_t usb_adc_hw_ch = req->channels;
    uint32_t usb_adc_hw_bits = 16u;
    bool uses_shared_cap = false;

    if (usb_adc_card >= 1) {
        const char *dac_root = getenv("DIJUN_USB_DAC_SYSROOT");
        bool opened = false;
        if (!ctx->mock_mode && ctx->fn_pcm_open && ctx->fn_pcm_is_ready) {
            const uint32_t try_ch[3] = { req->channels, (req->channels == 2u) ? 1u : 2u, 1u };
            for (size_t ci = 0; ci < 3u && !opened; ci++) {
                if (ci > 0u && try_ch[ci] == try_ch[ci - 1u]) continue;
                if (ci == 2u && try_ch[2] == try_ch[0]) continue;
                struct tinyalsa_pcm_config ucfg;
                memset(&ucfg, 0, sizeof(ucfg));
                ucfg.channels = try_ch[ci];
                ucfg.rate = req->sample_rate;
                ucfg.period_size = req->sample_rate / 50u;
                if (ucfg.period_size < 64u) ucfg.period_size = 64u;
                ucfg.period_count = 4u;
                ucfg.format = TINYALSA_PCM_FORMAT_S16;
                hw_pcm = ctx->fn_pcm_open((unsigned int)usb_adc_card, 0u, TINYALSA_PCM_IN, &ucfg);
                if (hw_pcm && ctx->fn_pcm_is_ready(hw_pcm)) {
                    usb_adc_hw_rate = req->sample_rate;
                    usb_adc_hw_ch = try_ch[ci];
                    usb_adc_hw_bits = 16u;
                    opened = true;
                } else {
                    if (hw_pcm && ctx->fn_pcm_close) ctx->fn_pcm_close(hw_pcm);
                    hw_pcm = NULL;
                }
            }
        }
        if (!opened && (!ctx->mock_mode || (dac_root && dac_root[0] != '\0'))) {
            if (xr_usb_adc_open_capture(dac_root, usb_adc_card, req->sample_rate, req->channels, eff_bits,
                                        &usb_adc_fd, &usb_adc_hw_rate, &usb_adc_hw_ch, &usb_adc_hw_bits) == 0 &&
                usb_adc_fd >= 0) {
                opened = true;
            }
        }
        if (!opened && !ctx->mock_mode) {
            close(dup_shm);
            close(dup_evt);
            close(evt_fd);
            munmap(ring, shm_bytes);
            close(shm_fd);
            return -ENODEV;
        }
    } else if (!ctx->mock_mode) {
        if (bit_perfect) {
            const char *dac_root = getenv("DIJUN_USB_DAC_SYSROOT");
            bool opened = false;
            if (ctx->fn_pcm_open && ctx->fn_pcm_is_ready &&
                dac_plan.alsa_fmt != DIJUN_ALSA_FMT_DSD_U32_BE) {
                struct tinyalsa_pcm_config ucfg;
                memset(&ucfg, 0, sizeof(ucfg));
                ucfg.channels = dac_plan.channels;
                ucfg.rate = dac_plan.rate_hz;
                ucfg.period_size = dac_plan.rate_hz / 50u;
                if (ucfg.period_size < 64u) ucfg.period_size = 64u;
                ucfg.period_count = 4u;
                ucfg.format = dac_plan.tinyalsa_fmt;
                hw_pcm = ctx->fn_pcm_open((unsigned int)dac_plan.card_idx, 0u, TINYALSA_PCM_OUT, &ucfg);
                if (hw_pcm && ctx->fn_pcm_is_ready(hw_pcm)) {
                    opened = true;
                } else {
                    if (hw_pcm && ctx->fn_pcm_close) ctx->fn_pcm_close(hw_pcm);
                    hw_pcm = NULL;
                }
            }
            if (!opened) {
                if (xr_usb_dac_alsa_open_hw(dac_root, &dac_plan, &usb_dac_fd) == 0 && usb_dac_fd >= 0) {
                    opened = true;
                }
            }
            if (!opened) {
                bridge_diag_logf("usb_dac_open_fail card=%d rate=%u bits=%u fmt=%u",
                                 dac_plan.card_idx, dac_plan.rate_hz, dac_plan.bit_width, dac_plan.alsa_fmt);
                close(dup_shm);
                close(dup_evt);
                close(evt_fd);
                munmap(ring, shm_bytes);
                close(shm_fd);
                return -ENODEV;
            }
            bridge_diag_logf("usb_dac_open_ok card=%d rate=%u bits=%u alsa_fmt=%u dop=%u",
                             dac_plan.card_idx, dac_plan.rate_hz, dac_plan.bit_width,
                             dac_plan.alsa_fmt, dac_plan.dop_dsd_rate);
        } else if (is_capture && !is_incall_rec) {
            /* CAM-AUD-01/02 + Mod10: Multiplex concurrent card0 pcmC0D2c capture streams over
             * shared_cap_pcm, with diagnostic error logs and 8000/16000Hz -> 48000Hz fallback. */
            pthread_mutex_lock(&ctx->cap_hw_lock);
            if (ctx->shared_cap_pcm != NULL && ctx->shared_cap_refs > 0u &&
                ctx->shared_cap_dev == pcm_dev && ctx->shared_cap_ch == req->channels &&
                (ctx->shared_cap_rate == hw_rate ||
                 xr_cap_decim_ratio(ctx->shared_cap_rate, hw_rate) > 1u)) {
                hw_pcm = ctx->shared_cap_pcm;
                hw_rate = ctx->shared_cap_rate;
                ctx->shared_cap_refs++;
                uses_shared_cap = true;
                bridge_diag_logf("pcm_open shared_cap reuse dev=%u is_cap=1 req_rate=%u hw_rate=%u ch=%u refs=%u",
                                 pcm_dev, req->sample_rate, hw_rate, req->channels, ctx->shared_cap_refs);
                pthread_mutex_unlock(&ctx->cap_hw_lock);
            } else {
                if (!ctx->fn_pcm_open || !ctx->fn_pcm_is_ready) {
                    pthread_mutex_unlock(&ctx->cap_hw_lock);
                    bridge_diag_logf("pcm_open unavailable dev=%u is_cap=1 (missing tinyalsa symbols)", pcm_dev);
                    close(dup_shm);
                    close(dup_evt);
                    close(evt_fd);
                    munmap(ring, shm_bytes);
                    close(shm_fd);
                    return -ENODEV;
                }
                struct tinyalsa_pcm_config pcfg;
                memset(&pcfg, 0, sizeof(pcfg));
                pcfg.channels = req->channels;
                pcfg.rate = hw_rate;
                pcfg.period_size = low_lat ? (hw_rate / 200u) : (hw_rate / 50u);
                if (pcfg.period_size < 16u) pcfg.period_size = 16u;
                pcfg.period_count = 4u;
                pcfg.format = TINYALSA_PCM_FORMAT_S16;
                int saved_errno = 0;
                for (int attempt = 1; attempt <= 2; attempt++) {
                    errno = 0;
                    hw_pcm = ctx->fn_pcm_open(0, pcm_dev, TINYALSA_PCM_IN, &pcfg);
                    saved_errno = errno;
                    if (hw_pcm && ctx->fn_pcm_is_ready(hw_pcm)) {
                        bridge_diag_logf("pcm_open ok attempt=%d dev=%u is_cap=1 req_rate=%u hw_rate=%u ch=%u flags=0x%x",
                                         attempt, pcm_dev, req->sample_rate, hw_rate, req->channels, flags);
                        break;
                    }
                    const char *err_str = (hw_pcm && ctx->fn_pcm_get_error)
                                              ? ctx->fn_pcm_get_error(hw_pcm)
                                              : (saved_errno ? strerror(saved_errno) : "pcm_open_null");
                    if (!err_str || err_str[0] == '\0') err_str = "unknown";
                    bridge_diag_logf("pcm_open fail attempt=%d dev=%u is_cap=1 req_rate=%u hw_rate=%u ch=%u errno=%d err=%s",
                                     attempt, pcm_dev, req->sample_rate, hw_rate, req->channels, saved_errno, err_str);
                    if (hw_pcm && ctx->fn_pcm_close) ctx->fn_pcm_close(hw_pcm);
                    hw_pcm = NULL;
                    if (attempt == 1) sync_alsa_in_controls(ctx, ctx->active_in_route);
                }
                /* If low-latency pcmC0D1c is busy/unrouted during voice_comm (4097), fall back to pcmC0D2c */
                if (!hw_pcm && pcm_dev == 1u) {
                    pcm_dev = 2u;
                    flags = (flags & ~DIJUN_AUDIO_FLAG_LOW_LATENCY) | DIJUN_AUDIO_FLAG_PRIMARY;
                    pcfg.period_size = (hw_rate / 50u >= 16u) ? (hw_rate / 50u) : 16u;
                    if (ctx->shared_cap_pcm != NULL && ctx->shared_cap_refs > 0u &&
                        ctx->shared_cap_dev == pcm_dev && ctx->shared_cap_ch == req->channels &&
                        (ctx->shared_cap_rate == hw_rate ||
                         xr_cap_decim_ratio(ctx->shared_cap_rate, hw_rate) > 1u)) {
                        hw_pcm = ctx->shared_cap_pcm;
                        hw_rate = ctx->shared_cap_rate;
                        ctx->shared_cap_refs++;
                        uses_shared_cap = true;
                        bridge_diag_logf("pcm_open fallback_dev2 shared_cap reuse req_rate=%u hw_rate=%u ch=%u refs=%u",
                                         req->sample_rate, hw_rate, req->channels, ctx->shared_cap_refs);
                    } else {
                        errno = 0;
                        hw_pcm = ctx->fn_pcm_open(0, pcm_dev, TINYALSA_PCM_IN, &pcfg);
                        saved_errno = errno;
                        if (hw_pcm && ctx->fn_pcm_is_ready(hw_pcm)) {
                            bridge_diag_logf("pcm_open ok fallback_dev=2 is_cap=1 req_rate=%u hw_rate=%u ch=%u",
                                             req->sample_rate, hw_rate, req->channels);
                        } else {
                            const char *err_str = (hw_pcm && ctx->fn_pcm_get_error)
                                                      ? ctx->fn_pcm_get_error(hw_pcm)
                                                      : (saved_errno ? strerror(saved_errno) : "pcm_open_null");
                            if (!err_str || err_str[0] == '\0') err_str = "unknown";
                            bridge_diag_logf("pcm_open fail fallback_dev=2 is_cap=1 req_rate=%u hw_rate=%u ch=%u errno=%d err=%s",
                                             req->sample_rate, hw_rate, req->channels, saved_errno, err_str);
                            if (hw_pcm && ctx->fn_pcm_close) ctx->fn_pcm_close(hw_pcm);
                            hw_pcm = NULL;
                        }
                    }
                }
                /* Mod10: If 8000/16000Hz capture fails (e.g. -EINVAL on fixed-rate card0 FE),
                 * fall back through 48000Hz (6:1 / 3:1) then 16000Hz (2:1 for 8kHz). */
                uint32_t fb_rates[2] = {0u, 0u};
                size_t fb_n = !hw_pcm ? xr_cap_fallback_rates(hw_rate, fb_rates) : 0u;
                uint32_t orig_hw_rate = hw_rate;
                for (size_t fi = 0u; !hw_pcm && fi < fb_n; fi++) {
                    uint32_t cand_rate = fb_rates[fi];
                    pcfg.rate = cand_rate;
                    pcfg.period_size = ((flags & DIJUN_AUDIO_FLAG_LOW_LATENCY) != 0u)
                                           ? (cand_rate / 200u)
                                           : (cand_rate / 50u);
                    if (pcfg.period_size < 16u) pcfg.period_size = 16u;
                    bridge_diag_logf("pcm_open rate_fallback dev=%u is_cap=1 req_rate=%u hw_rate=%u->%u ch=%u prev_errno=%d",
                                     pcm_dev, req->sample_rate, orig_hw_rate, cand_rate, req->channels, saved_errno);
                    if (ctx->shared_cap_pcm != NULL && ctx->shared_cap_refs > 0u &&
                        ctx->shared_cap_dev == pcm_dev && ctx->shared_cap_rate == cand_rate &&
                        ctx->shared_cap_ch == req->channels) {
                        hw_pcm = ctx->shared_cap_pcm;
                        hw_rate = cand_rate;
                        ctx->shared_cap_refs++;
                        uses_shared_cap = true;
                        bridge_diag_logf("pcm_open rate_fallback shared_cap reuse dev=%u req_rate=%u hw_rate=%u ch=%u refs=%u",
                                         pcm_dev, req->sample_rate, cand_rate, req->channels, ctx->shared_cap_refs);
                    } else {
                        errno = 0;
                        hw_pcm = ctx->fn_pcm_open(0, pcm_dev, TINYALSA_PCM_IN, &pcfg);
                        saved_errno = errno;
                        if (hw_pcm && ctx->fn_pcm_is_ready(hw_pcm)) {
                            hw_rate = cand_rate;
                            bridge_diag_logf("pcm_open ok rate_fallback dev=%u is_cap=1 req_rate=%u hw_rate=%u ch=%u",
                                             pcm_dev, req->sample_rate, cand_rate, req->channels);
                        } else {
                            const char *err_str = (hw_pcm && ctx->fn_pcm_get_error)
                                                      ? ctx->fn_pcm_get_error(hw_pcm)
                                                      : (saved_errno ? strerror(saved_errno) : "pcm_open_null");
                            if (!err_str || err_str[0] == '\0') err_str = "unknown";
                            bridge_diag_logf("pcm_open fail rate_fallback dev=%u is_cap=1 req_rate=%u hw_rate=%u ch=%u errno=%d err=%s",
                                             pcm_dev, req->sample_rate, cand_rate, req->channels, saved_errno, err_str);
                            if (hw_pcm && ctx->fn_pcm_close) ctx->fn_pcm_close(hw_pcm);
                            hw_pcm = NULL;
                        }
                    }
                }
                if (!hw_pcm) {
                    pthread_mutex_unlock(&ctx->cap_hw_lock);
                    int fail_rc = (saved_errno > 0) ? -saved_errno : -ENODEV;
                    bridge_diag_logf("pcm_open giveup dev=%u is_cap=1 req_rate=%u hw_rate=%u ch=%u rc=%d",
                                     pcm_dev, req->sample_rate, hw_rate, req->channels, fail_rc);
                    close(dup_shm);
                    close(dup_evt);
                    close(evt_fd);
                    munmap(ring, shm_bytes);
                    close(shm_fd);
                    return fail_rc;
                }
                if (ctx->shared_cap_pcm == NULL) {
                    ctx->shared_cap_pcm = hw_pcm;
                    ctx->shared_cap_dev = pcm_dev;
                    ctx->shared_cap_rate = hw_rate;
                    ctx->shared_cap_ch = req->channels;
                    ctx->shared_cap_refs = 1u;
                    uses_shared_cap = true;
                }
                pthread_mutex_unlock(&ctx->cap_hw_lock);
            }
        } else if (!is_capture) {
            if (!ctx->fn_pcm_open || !ctx->fn_pcm_is_ready) {
                bridge_diag_logf("pcm_open unavailable dev=%u is_cap=0 (missing tinyalsa symbols)",
                                 pcm_dev);
                close(dup_shm);
                close(dup_evt);
                close(evt_fd);
                munmap(ring, shm_bytes);
                close(shm_fd);
                return -ENODEV;
            }
            int saved_errno = 0;
            bool tried_any = false;
            for (size_t k = 0; k < fe_cand_cnt && !hw_pcm; k++) {
                uint32_t cand_dev = fe_cands[k];
                if (xr_audio_playback_fe_in_use(ctx, cand_dev, NULL, false)) {
                    continue;
                }
                const char *uc = out_route_to_xml_path_for_dev(ctx->active_out_route, cand_dev, false);
                if (!uc) continue;
                tried_any = true;

                bool had_fe_active = (cand_dev < XR_AUDIO_PLAYBACK_FE_SLOTS &&
                                      ctx->active_fe_path_out[cand_dev][0] != '\0');
                if (!ctx->aidl_incall_active) {
                    apply_xml_route_out_for_fe(ctx, cand_dev, uc,
                                               out_route_to_dev_path(ctx->active_out_route));
                } else {
                    apply_fe_only_xml_route_out(ctx, cand_dev, uc);
                }

                if (is_dp_out) {
                    /* Program already-negotiated FK_XR_MI2S0_RX BE kcontrol strictly BEFORE pcm_open/prepare
                     * for ALL DP_AUX streams (including non-bit-exact stereo streams to clear stale BE state),
                     * without ever re-reading/mutating negotiated geometry mid-open! */
                    (void)xr_audio_write_dp_mi2s0_kctl(ctx, dp_be_rate, dp_be_bits, dp_be_ch, dp_be_fmt);
                }

                struct tinyalsa_pcm_config pcfg;
                memset(&pcfg, 0, sizeof(pcfg));
                pcfg.channels = eff_ch;
                pcfg.rate = hw_rate;
                pcfg.period_size = (cand_dev == 0u || low_lat) ? (hw_rate / 200u) : (hw_rate / 50u);
                if (pcfg.period_size < 16u) pcfg.period_size = 16u;
                pcfg.period_count = 4u;
                pcfg.format = dp_bit_exact ? dp_be_fmt : TINYALSA_PCM_FORMAT_S16;

                for (int attempt = 1; attempt <= 2; attempt++) {
                    errno = 0;
                    hw_pcm = ctx->fn_pcm_open(0, cand_dev, TINYALSA_PCM_OUT, &pcfg);
                    saved_errno = errno;
                    if (hw_pcm && ctx->fn_pcm_is_ready(hw_pcm)) {
                        pcm_dev = cand_dev;
                        bridge_diag_logf("pcm_open ok attempt=%d dev=%u is_cap=0 rate=%u hw_rate=%u ch=%u flags=0x%x smartpa=%d",
                                         attempt, pcm_dev,
                                         req->sample_rate, hw_rate, req->channels, flags, (int)ctx->smartpa_protected);
                        break;
                    }
                    const char *err_str = (hw_pcm && ctx->fn_pcm_get_error)
                                              ? ctx->fn_pcm_get_error(hw_pcm)
                                              : (saved_errno ? strerror(saved_errno) : "pcm_open_null");
                    if (!err_str || err_str[0] == '\0') err_str = "unknown";
                    bridge_diag_logf("pcm_open fail attempt=%d dev=%u is_cap=0 errno=%d err=%s",
                                     attempt, cand_dev, saved_errno, err_str);
                    if (hw_pcm && ctx->fn_pcm_close) ctx->fn_pcm_close(hw_pcm);
                    hw_pcm = NULL;
                    if (saved_errno == EBUSY) {
                        break;
                    }
                    if (attempt == 1) {
                        if (__atomic_load_n(&ctx->call_mode, __ATOMIC_ACQUIRE) != DIJUN_AUDIO_MODE_IN_CALL &&
                            cand_dev < XR_AUDIO_PLAYBACK_FE_SLOTS && ctx->fn_mixer_open &&
                            ctx->fn_mixer_close && ctx->fn_mixer_get_ctl_by_name) {
                            char mx_ctl[64];
                            snprintf(mx_ctl, sizeof(mx_ctl), "XR_TDM7_RX Mixer XR_media%u", cand_dev);
                            void *mx = ctx->fn_mixer_open(0u);
                            if (mx) {
                                mixer_set_int_force(ctx, mx, mx_ctl, 1);
                                ctx->fn_mixer_close(mx);
                            }
                        }
                        sync_alsa_out_controls(ctx, ctx->active_out_route);
                    }
                }
                if (!hw_pcm && !had_fe_active) {
                    reset_fe_xml_route_out(ctx, cand_dev);
                }
            }
            if (!hw_pcm) {
                if (!has_stream_dir(ctx, false, false) && !ctx->fk_incall_active) {
                    reset_xml_route_out(ctx);
                }
                int fail_rc = (saved_errno > 0) ? -saved_errno : (tried_any ? -ENODEV : -EBUSY);
                bridge_diag_logf("pcm_open giveup dev=%u is_cap=0 rc=%d", pcm_dev, fail_rc);
                close(dup_shm);
                close(dup_evt);
                close(evt_fd);
                munmap(ring, shm_bytes);
                close(shm_fd);
                return fail_rc;
            }
        } else {
            if (!ctx->fn_pcm_open || !ctx->fn_pcm_is_ready) {
                bridge_diag_logf("pcm_open unavailable dev=%u is_cap=%d (missing tinyalsa symbols)",
                                 pcm_dev, (int)is_capture);
                close(dup_shm);
                close(dup_evt);
                close(evt_fd);
                munmap(ring, shm_bytes);
                close(shm_fd);
                return -ENODEV;
            }
            struct tinyalsa_pcm_config pcfg;
            memset(&pcfg, 0, sizeof(pcfg));
            pcfg.channels = req->channels;
            pcfg.rate = hw_rate;
            pcfg.period_size = low_lat ? (hw_rate / 200u) : (hw_rate / 50u);
            if (pcfg.period_size < 16u) pcfg.period_size = 16u;
            pcfg.period_count = 4u;
            pcfg.format = TINYALSA_PCM_FORMAT_S16;

            int saved_errno = 0;
            for (int attempt = 1; attempt <= 2; attempt++) {
                errno = 0;
                hw_pcm = ctx->fn_pcm_open(0, pcm_dev, TINYALSA_PCM_IN, &pcfg);
                saved_errno = errno;
                if (hw_pcm && ctx->fn_pcm_is_ready(hw_pcm)) {
                    bridge_diag_logf("pcm_open ok attempt=%d dev=%u is_cap=1 rate=%u hw_rate=%u ch=%u flags=0x%x smartpa=%d",
                                     attempt, pcm_dev,
                                     req->sample_rate, hw_rate, req->channels, flags, (int)ctx->smartpa_protected);
                    break;
                }
                const char *err_str = (hw_pcm && ctx->fn_pcm_get_error)
                                          ? ctx->fn_pcm_get_error(hw_pcm)
                                          : (saved_errno ? strerror(saved_errno) : "pcm_open_null");
                if (!err_str || err_str[0] == '\0') err_str = "unknown";
                bridge_diag_logf("pcm_open fail attempt=%d dev=%u is_cap=1 errno=%d err=%s",
                                 attempt, pcm_dev, saved_errno, err_str);
                if (hw_pcm && ctx->fn_pcm_close) ctx->fn_pcm_close(hw_pcm);
                hw_pcm = NULL;
                if (attempt == 1) {
                    if (is_incall_rec) {
                        apply_incall_rec_route(ctx);
                    } else {
                        sync_alsa_in_controls(ctx, ctx->active_in_route);
                    }
                }
            }
            uint32_t fb_rates[2] = {0u, 0u};
            size_t fb_n = !hw_pcm ? xr_cap_fallback_rates(hw_rate, fb_rates) : 0u;
            uint32_t orig_hw_rate = hw_rate;
            for (size_t fi = 0u; !hw_pcm && fi < fb_n; fi++) {
                uint32_t cand_rate = fb_rates[fi];
                pcfg.rate = cand_rate;
                pcfg.period_size = low_lat ? (cand_rate / 200u) : (cand_rate / 50u);
                if (pcfg.period_size < 16u) pcfg.period_size = 16u;
                bridge_diag_logf("pcm_open rate_fallback dev=%u is_cap=1 incall_rec=%d req_rate=%u hw_rate=%u->%u ch=%u prev_errno=%d",
                                 pcm_dev, (int)is_incall_rec, req->sample_rate, orig_hw_rate, cand_rate, req->channels, saved_errno);
                errno = 0;
                hw_pcm = ctx->fn_pcm_open(0, pcm_dev, TINYALSA_PCM_IN, &pcfg);
                saved_errno = errno;
                if (hw_pcm && ctx->fn_pcm_is_ready(hw_pcm)) {
                    hw_rate = cand_rate;
                    bridge_diag_logf("pcm_open ok rate_fallback dev=%u is_cap=1 incall_rec=%d req_rate=%u hw_rate=%u ch=%u",
                                     pcm_dev, (int)is_incall_rec, req->sample_rate, cand_rate, req->channels);
                } else {
                    const char *err_str = (hw_pcm && ctx->fn_pcm_get_error)
                                              ? ctx->fn_pcm_get_error(hw_pcm)
                                              : (saved_errno ? strerror(saved_errno) : "pcm_open_null");
                    if (!err_str || err_str[0] == '\0') err_str = "unknown";
                    bridge_diag_logf("pcm_open fail rate_fallback dev=%u is_cap=1 incall_rec=%d req_rate=%u hw_rate=%u ch=%u errno=%d err=%s",
                                     pcm_dev, (int)is_incall_rec, req->sample_rate, cand_rate, req->channels, saved_errno, err_str);
                    if (hw_pcm && ctx->fn_pcm_close) ctx->fn_pcm_close(hw_pcm);
                    hw_pcm = NULL;
                }
            }
            if (!hw_pcm) {
                int fail_rc = (saved_errno > 0) ? -saved_errno : -ENODEV;
                bridge_diag_logf("pcm_open giveup dev=%u is_cap=1 incall_rec=%d req_rate=%u hw_rate=%u ch=%u rc=%d",
                                 pcm_dev, (int)is_incall_rec, req->sample_rate, hw_rate, req->channels, fail_rc);
                close(dup_shm);
                close(dup_evt);
                close(evt_fd);
                munmap(ring, shm_bytes);
                close(shm_fd);
                return fail_rc;
            }
        }
    } else if (is_capture && !is_incall_rec && usb_adc_card < 1) {
        pthread_mutex_lock(&ctx->cap_hw_lock);
        if (ctx->shared_cap_refs == 0u) {
            ctx->shared_cap_dev = pcm_dev;
            ctx->shared_cap_rate = hw_rate;
            ctx->shared_cap_ch = req->channels;
            ctx->shared_cap_refs = 1u;
            uses_shared_cap = true;
        } else if (ctx->shared_cap_dev == pcm_dev &&
                   ctx->shared_cap_rate == hw_rate &&
                   ctx->shared_cap_ch == req->channels) {
            ctx->shared_cap_refs++;
            uses_shared_cap = true;
        }
        pthread_mutex_unlock(&ctx->cap_hw_lock);
    }

    if (ctx->mock_mode && is_dp_out) {
        (void)xr_audio_write_dp_mi2s0_kctl(ctx, dp_be_rate, dp_be_bits, dp_be_ch, dp_be_fmt);
    }

    memset(ring, 0, sizeof(*ring));
    ring->magic = DIJUN_AUDIO_RING_MAGIC;
    ring->version = 1u;
    ring->sample_rate = bit_perfect ? dac_plan.rate_hz : (dp_bit_exact ? dp_be_rate : req->sample_rate);
    ring->channels = eff_ch;
    ring->bytes_per_frame = bpf;
    ring->capacity_frames = cap_frames;
    ring->stream_flags = flags;
    ring->route_id = is_capture ? ctx->active_in_route : ctx->active_out_route;

    memset(slot, 0, sizeof(*slot));
    slot->in_use = true;
    slot->is_capture = is_capture;
    slot->is_incall_rec = is_incall_rec;
    slot->bit_perfect_active = bit_perfect;
    slot->dp_bit_exact_active = dp_bit_exact;
    slot->dp_mi2s0_active = is_dp_out;
    slot->dp_be_rate_hz = dp_be_rate;
    slot->dp_be_bits = dp_be_bits;
    slot->dp_be_ch = dp_be_ch;
    slot->dp_be_pcm_fmt = dp_be_fmt;
    slot->uses_shared_cap = uses_shared_cap;
    slot->stream_id = ctx->next_stream_id++;
    if (ctx->next_stream_id == 0) ctx->next_stream_id = 1u;
    slot->pcm_device_id = pcm_dev;
    slot->sample_rate = bit_perfect ? dac_plan.rate_hz : (dp_bit_exact ? dp_be_rate : req->sample_rate);
    slot->hw_sample_rate = hw_rate;
    slot->channels = eff_ch;
    slot->bit_width = eff_bits;
    slot->bytes_per_frame = bpf;
    slot->stream_flags = flags;
    slot->volume_q20 = 1000000u;
    slot->limiter_env_gain = 1.0f;
    dijun_spk_dsp_reset(&slot->spk_dsp, hw_rate, slot->channels);
    if (is_capture && xr_cap_decim_ratio(hw_rate, slot->sample_rate) > 1u) {
        xr_cap_decim_reset(&slot->src48, hw_rate, slot->sample_rate, slot->channels);
    } else {
        dijun_src48_reset(&slot->src48,
                          is_capture ? ((usb_adc_card >= 1 && usb_adc_hw_rate > 0u) ? usb_adc_hw_rate : hw_rate)
                                     : slot->sample_rate,
                          is_capture ? slot->sample_rate : hw_rate,
                          slot->channels);
    }
    slot->shm_fd = shm_fd;
    slot->evt_fd = evt_fd;
    slot->shm_bytes = shm_bytes;
    slot->ring = ring;
    slot->tinyalsa_pcm = hw_pcm;
    slot->usb_dac_card_idx = bit_perfect ? dac_plan.card_idx : -1;
    slot->usb_dac_fd = usb_dac_fd;
    slot->usb_dac_alsa_fmt = bit_perfect ? dac_plan.alsa_fmt : DIJUN_ALSA_FMT_S16_LE;
    slot->dop_dsd_rate = bit_perfect ? dac_plan.dop_dsd_rate : 0u;
    slot->usb_adc_card_idx = usb_adc_card;
    slot->usb_adc_fd = usb_adc_fd;
    slot->usb_adc_hw_rate = usb_adc_hw_rate;
    slot->usb_adc_hw_ch = usb_adc_hw_ch;
    slot->usb_adc_hw_bits = usb_adc_hw_bits;
    if (is_incall_rec) {
        ctx->incall_rec_active_count++;
    }
    if (bit_perfect) {
        pthread_mutex_lock(&ctx->profile_lock);
        ctx->active_dac_plan = dac_plan;
        pthread_mutex_unlock(&ctx->profile_lock);
        xr_audio_write_runtime_state(ctx);
    }

    resp->stream_id = slot->stream_id;
    resp->pcm_device_id = pcm_dev;
    resp->ring_bytes = (uint32_t)shm_bytes;
    resp->capacity_frames = cap_frames;
    resp->stream_flags = flags;
    *out_dup_shm_fd = dup_shm;
    *out_dup_evt_fd = dup_evt;
    return 0;
}

int xr_audio_close_stream(struct xr_audio_ctx *ctx, uint32_t stream_id) {
    struct xr_audio_stream *s = find_stream(ctx, stream_id);
    if (!s) return -ENOENT;
    bool is_cap = s->is_capture;
    bool was_incall_rec = s->is_incall_rec;
    bool was_bp = s->bit_perfect_active;
    uint32_t closed_pcm_dev = s->pcm_device_id;
    if (s->uses_shared_cap) {
        pthread_mutex_lock(&ctx->cap_hw_lock);
        if (ctx->shared_cap_refs > 0u) ctx->shared_cap_refs--;
        if (ctx->shared_cap_refs == 0u) {
            if (ctx->shared_cap_pcm && ctx->fn_pcm_close) {
                ctx->fn_pcm_close(ctx->shared_cap_pcm);
            }
            ctx->shared_cap_pcm = NULL;
        }
        s->tinyalsa_pcm = NULL;
        s->uses_shared_cap = false;
        pthread_mutex_unlock(&ctx->cap_hw_lock);
    } else if (s->tinyalsa_pcm && ctx->fn_pcm_close) {
        ctx->fn_pcm_close(s->tinyalsa_pcm);
        s->tinyalsa_pcm = NULL;
    }
    if (s->usb_dac_fd >= 0) {
        close(s->usb_dac_fd);
        s->usb_dac_fd = -1;
    }
    if (s->usb_adc_fd >= 0) {
        close(s->usb_adc_fd);
        s->usb_adc_fd = -1;
    }
    if (s->ring && s->shm_bytes > 0) {
        munmap(s->ring, s->shm_bytes);
        s->ring = NULL;
    }
    if (s->evt_fd >= 0) { close(s->evt_fd); s->evt_fd = -1; }
    if (s->shm_fd >= 0) { close(s->shm_fd); s->shm_fd = -1; }
    s->in_use = false;
    s->is_incall_rec = false;
    s->bit_perfect_active = false;
    s->dp_bit_exact_active = false;
    s->usb_dac_card_idx = -1;
    s->usb_adc_card_idx = -1;
    __atomic_store_n(&s->running, false, __ATOMIC_RELEASE);
    if (was_incall_rec) {
        if (ctx->incall_rec_active_count > 0u) ctx->incall_rec_active_count--;
        if (ctx->incall_rec_active_count == 0u) {
            reset_incall_rec_route(ctx);
        }
    } else if (!was_bp && !ctx->fk_incall_active) {
        if (is_cap) {
            if (!has_stream_dir(ctx, true, false)) {
                reset_xml_route_in(ctx);
            }
        } else {
            if (!xr_audio_playback_fe_in_use(ctx, closed_pcm_dev, NULL, false)) {
                reset_fe_xml_route_out(ctx, closed_pcm_dev);
            }
            if (!has_stream_dir(ctx, false, false)) {
                reset_xml_route_out(ctx);
                /* Reset pre-PMU re-probe state & latch when all speaker playback streams close */
                xr_audio_reset_dsp_reprobe_state(ctx, true);
            }
        }
    }
    if (was_bp) {
        pthread_mutex_lock(&ctx->profile_lock);
        ctx->active_dac_plan.bit_perfect = false;
        ctx->active_dac_plan.dop_dsd_rate = 0u;
        pthread_mutex_unlock(&ctx->profile_lock);
        xr_audio_write_runtime_state(ctx);
    }
    return 0;
}

int xr_audio_stream_ctl(struct xr_audio_ctx *ctx, uint16_t opcode,
                        uint32_t stream_id, uint32_t arg_u32) {
    if (!ctx || !ctx->initialized) return -EINVAL;
    if (opcode == DIJUN_AUDIO_OP_SET_MIC_MUTE) {
        bool mm = (arg_u32 != 0);
        __atomic_store_n(&ctx->mic_muted, mm, __ATOMIC_RELEASE);
        if (ctx->aidl_incall_active && ctx->bndk_module) {
            (void)xr_bndk_set_mic_mute(ctx, mm);
        }
        return 0;
    }
    if (opcode == DIJUN_AUDIO_OP_SET_VOICE_VOL) {
        if (arg_u32 > 1000000u) return -EINVAL;
        ctx->voice_vol_q20 = arg_u32;
        if (ctx->aidl_incall_active && ctx->bndk_telephony) {
            (void)xr_bndk_set_voice_volume(ctx, (float)arg_u32 / 1000000.0f);
        }
        return 0;
    }

    struct xr_audio_stream *s = find_stream(ctx, stream_id);
    if (!s) return -ENOENT;

    switch (opcode) {
    case DIJUN_AUDIO_OP_START_RENDER:
    case DIJUN_AUDIO_OP_START_CAPTURE: {
        bool was_running = __atomic_load_n(&s->running, __ATOMIC_ACQUIRE);
        if (s->is_incall_rec) {
            apply_incall_rec_route(ctx);
        } else if (s->is_capture) {
            uint32_t cm_now = __atomic_load_n(&ctx->call_mode, __ATOMIC_ACQUIRE);
            bool want_voice_in = ((s->stream_flags & DIJUN_AUDIO_FLAG_VOICE_COMM) != 0u) ||
                                 (cm_now == DIJUN_AUDIO_MODE_IN_COMMUNICATION);
            if (!ctx->aidl_incall_active && s->usb_adc_card_idx < 1) {
                apply_xml_route_in(ctx, in_route_to_xml_path(ctx->active_in_route, want_voice_in),
                                   in_route_to_dev_path(ctx->active_in_route));
            }
            /* MOD10 10.2: Clear stale ALSA overrun state on SoundRecorder pause -> resume
             * without disturbing any concurrently running shared-capture sibling. */
            if (!was_running) {
                if (s->tinyalsa_pcm && ctx->fn_pcm_prepare) {
                    if (!s->uses_shared_cap) {
                        (void)ctx->fn_pcm_prepare(s->tinyalsa_pcm);
                    } else {
                        pthread_mutex_lock(&ctx->cap_hw_lock);
                        bool peer_running = false;
                        for (size_t pi = 0u; pi < XR_MAX_AUDIO_STREAMS; pi++) {
                            const struct xr_audio_stream *ps = &ctx->streams[pi];
                            if (ps != s && ps->in_use && ps->is_capture &&
                                ps->uses_shared_cap &&
                                __atomic_load_n(&ps->running, __ATOMIC_ACQUIRE)) {
                                peer_running = true;
                                break;
                            }
                        }
                        if (!peer_running) {
                            (void)ctx->fn_pcm_prepare(s->tinyalsa_pcm);
                        }
                        pthread_mutex_unlock(&ctx->cap_hw_lock);
                    }
                }
                if (s->usb_adc_fd >= 0) {
                    struct stat ust;
                    if (fstat(s->usb_adc_fd, &ust) == 0 && S_ISCHR(ust.st_mode)) {
                        (void)ioctl(s->usb_adc_fd, XR_SNDRV_PCM_IOCTL_PREPARE);
                    }
                }
            }
        } else if (!s->bit_perfect_active) {
            const char *uc = out_route_to_xml_path_for_dev(ctx->active_out_route, s->pcm_device_id, false);
            if (!uc) {
                uc = out_route_to_xml_path_for_dev(ctx->active_out_route, 1u, false);
            }
            if (!ctx->aidl_incall_active) {
                apply_xml_route_out_for_fe(ctx, s->pcm_device_id, uc,
                                           out_route_to_dev_path(ctx->active_out_route));
            } else {
                apply_fe_only_xml_route_out(ctx, s->pcm_device_id, uc);
            }
            if (s->dp_mi2s0_active) {
                (void)xr_audio_write_dp_mi2s0_kctl(ctx, s->dp_be_rate_hz, s->dp_be_bits,
                                                   s->dp_be_ch, s->dp_be_pcm_fmt);
                if (s->tinyalsa_pcm && ctx->fn_pcm_prepare) {
                    (void)ctx->fn_pcm_prepare(s->tinyalsa_pcm);
                }
            }
        }
        __atomic_store_n(&s->running, true, __ATOMIC_RELEASE);
        s->paused = false;
        return 0;
    }
    case DIJUN_AUDIO_OP_STOP_RENDER:
    case DIJUN_AUDIO_OP_STOP_CAPTURE:
        __atomic_store_n(&s->running, false, __ATOMIC_RELEASE);
        s->paused = false;
        if (s->is_incall_rec) {
            if (!has_incall_rec_stream(ctx, true)) {
                reset_incall_rec_route(ctx);
            }
        } else if (!s->bit_perfect_active && !ctx->fk_incall_active) {
            if (s->is_capture) {
                if (!has_stream_dir(ctx, true, true)) {
                    reset_xml_route_in(ctx);
                }
            } else {
                if (!xr_audio_playback_fe_in_use(ctx, s->pcm_device_id, s, true)) {
                    reset_fe_xml_route_out(ctx, s->pcm_device_id);
                }
                if (!has_stream_dir(ctx, false, true)) {
                    reset_xml_route_out(ctx);
                    xr_audio_reset_dsp_reprobe_state(ctx, true);
                }
            }
        }
        return 0;
    case DIJUN_AUDIO_OP_PAUSE_RENDER:
        if (!__atomic_load_n(&s->running, __ATOMIC_ACQUIRE)) return -EINVAL;
        s->paused = true;
        return 0;
    case DIJUN_AUDIO_OP_RESUME_RENDER:
        s->paused = false;
        __atomic_store_n(&s->running, true, __ATOMIC_RELEASE);
        return 0;
    case DIJUN_AUDIO_OP_FLUSH_RENDER: {
        uint32_t dsp_sr = s->hw_sample_rate ? s->hw_sample_rate : s->sample_rate;
        s->limiter_env_gain = 1.0f;
        dijun_spk_dsp_reset(&s->spk_dsp, dsp_sr, s->channels);
        dijun_src48_reset(&s->src48, s->sample_rate, dsp_sr, s->channels);
        if (s->ring) {
            uint64_t wr = __atomic_load_n(&s->ring->write_frames, __ATOMIC_ACQUIRE);
            __atomic_store_n(&s->ring->read_frames, wr, __ATOMIC_RELEASE);
        }
        if (s->tinyalsa_pcm && ctx->fn_pcm_prepare) {
            (void)ctx->fn_pcm_prepare(s->tinyalsa_pcm);
        }
        if (s->usb_dac_fd >= 0) {
            (void)ioctl(s->usb_dac_fd, XR_SNDRV_PCM_IOCTL_DROP);
            (void)ioctl(s->usb_dac_fd, XR_SNDRV_PCM_IOCTL_PREPARE);
        }
        return 0;
    }
    case DIJUN_AUDIO_OP_SET_VOLUME:
        if (arg_u32 > 1000000u) return -EINVAL;
        s->volume_q20 = arg_u32;
        return 0;
    case DIJUN_AUDIO_OP_SET_MUTE: {
        bool want_mute = (arg_u32 != 0);
        if (!s->is_capture && __atomic_load_n(&s->muted, __ATOMIC_ACQUIRE) != want_mute) {
            uint32_t dsp_sr = s->hw_sample_rate ? s->hw_sample_rate : s->sample_rate;
            s->limiter_env_gain = 1.0f;
            dijun_spk_dsp_reset(&s->spk_dsp, dsp_sr, s->channels);
        }
        __atomic_store_n(&s->muted, want_mute, __ATOMIC_RELEASE);
        return 0;
    }
    default:
        return -ENOTSUP;
    }
}

uint64_t xr_audio_apply_speaker_soft_limiter_s16(struct xr_audio_stream *s,
                                                 int16_t *samples,
                                                 size_t frames,
                                                 uint32_t channels,
                                                 uint32_t *out_peak) {
    float local_env = 1.0f;
    float *env_ptr = s ? &s->limiter_env_gain : &local_env;
    return dijun_spk_apply_limiter_stages_s16(env_ptr, samples, frames, channels, true, out_peak);
}

int xr_audio_commit_render(struct xr_audio_ctx *ctx, uint32_t stream_id,
                           uint32_t max_frames, struct dijun_audio_xfer_resp *resp) {
    struct xr_audio_stream *s = find_stream(ctx, stream_id);
    if (!s || s->is_capture || !s->ring || !resp) return -EINVAL;
    if (!__atomic_load_n(&s->running, __ATOMIC_ACQUIRE) || s->paused) return -EPIPE;

    struct dijun_audio_shm_ring *ring = s->ring;
    uint64_t wr = __atomic_load_n(&ring->write_frames, __ATOMIC_ACQUIRE);
    uint64_t rd = __atomic_load_n(&ring->read_frames, __ATOMIC_RELAXED);
    if (wr < rd) return -EPROTO;

    uint32_t bpf = s->bytes_per_frame;
    uint32_t hdr_bpf = __atomic_load_n(&ring->bytes_per_frame, __ATOMIC_RELAXED);
    uint32_t max_bpf = s->dp_bit_exact_active ? 32u : 8u;
    if (bpf < 2u || bpf > max_bpf || hdr_bpf != bpf ||
        s->shm_bytes <= DIJUN_AUDIO_SHM_HEADER_BYTES) {
        return -EPROTO;
    }
    uint32_t cap = (uint32_t)((s->shm_bytes - DIJUN_AUDIO_SHM_HEADER_BYTES) / bpf);
    uint32_t hdr_cap = __atomic_load_n(&ring->capacity_frames, __ATOMIC_RELAXED);
    if (cap < 512u || (cap & (cap - 1u)) != 0u || hdr_cap != cap) {
        return -EPROTO;
    }
    uint64_t avail = wr - rd;
    if (avail > cap) {
        rd = wr - cap;
        avail = cap;
        __atomic_add_fetch(&ring->xrun_count, 1u, __ATOMIC_RELAXED);
    }

    uint32_t to_consume = (uint32_t)avail;
    if (max_frames > 0 && to_consume > max_frames) to_consume = max_frames;

    uint8_t *ring_base = (uint8_t *)ring + DIJUN_AUDIO_SHM_HEADER_BYTES;

    /* 8192B raw_stage holds up to 1024 input frames; src_stage holds resampled 48kHz output */
    uint8_t raw_stage[1024u * 8u];
    int16_t src_stage[2048u * 2u];
    int16_t *stage_buf = (int16_t *)raw_stage;

    /* Snapshot profile flags cleanly */
    xr_audio_reload_profile_conf(ctx, false);
    pthread_mutex_lock(&ctx->profile_lock);
    struct dijun_audio_profile_cfg prof = ctx->profile;
    pthread_mutex_unlock(&ctx->profile_lock);

    uint32_t cm = __atomic_load_n(&ctx->call_mode, __ATOMIC_ACQUIRE);
    uint32_t done = 0;
    bool enforce_12db = (!s->bit_perfect_active) &&
                        (ctx->active_out_route == DIJUN_AUDIO_ROUTE_SPEAKER) &&
                        !(ctx->dsp_hw_verified && ctx->smartpa_protected);
    bool dp_bit_exact = true;
    if (ctx->active_out_route == DIJUN_AUDIO_ROUTE_DP_AUX) {
        refresh_dp_audio_policy_if_changed(ctx, false);
        pthread_mutex_lock(&ctx->profile_lock);
        dp_bit_exact = ctx->dp_bit_exact_lpcm;
        pthread_mutex_unlock(&ctx->profile_lock);
    }

    while (done < to_consume) {
        uint32_t chunk = to_consume - done;
        uint32_t max_stage_frames = (uint32_t)(sizeof(raw_stage) / bpf);
        if (max_stage_frames == 0u) return -EPROTO;
        if (chunk > 1024u) chunk = 1024u;
        if (chunk > max_stage_frames) chunk = max_stage_frames;
        uint32_t hw_sr = s->hw_sample_rate ? s->hw_sample_rate : s->sample_rate;
        if (!s->bit_perfect_active && !s->dp_bit_exact_active && s->sample_rate < hw_sr) {
            uint32_t max_in = (uint32_t)((1024ull * s->sample_rate) / hw_sr);
            if (max_in > 4u) max_in -= 4u;
            if (max_in < 16u) max_in = 16u;
            if (chunk > max_in) chunk = max_in;
        }
        uint32_t idx = (uint32_t)((rd + done) & (cap - 1u));
        uint32_t first = cap - idx;
        if (first > chunk) first = chunk;

        memcpy(raw_stage, ring_base + (size_t)idx * bpf, (size_t)first * bpf);
        if (first < chunk) {
            memcpy(raw_stage + (size_t)first * bpf,
                   ring_base, (size_t)(chunk - first) * bpf);
        }

        uint32_t blk_peak = 0u;
        uint32_t hw_frames = chunk;
        const void *pcm_write_ptr = raw_stage;
        if (s->bit_perfect_active) {
            /* PATH A: External USB DAC Bit-Perfect hardware passthrough.
             * ZERO resampling, ZERO software volume attenuation, ZERO SpatialDap, ZERO speaker DSP. */
            size_t n_bytes = (size_t)chunk * bpf;
            if (prof.usb_dac_dop_dsd != 0u && s->bit_width >= 24u) {
                uint32_t dop = xr_usb_dac_detect_dop_marker(raw_stage, n_bytes,
                                                            s->sample_rate, s->bit_width, s->channels);
                if (dop != 0u && s->dop_dsd_rate != dop) {
                    s->dop_dsd_rate = dop;
                    __atomic_fetch_or(&ring->stream_flags, DIJUN_AUDIO_FLAG_USB_DOP_DSD, __ATOMIC_RELEASE);
                    pthread_mutex_lock(&ctx->profile_lock);
                    ctx->active_dac_plan.dop_dsd_rate = dop;
                    pthread_mutex_unlock(&ctx->profile_lock);
                }
            }
            s->bit_perfect_crc32 = xr_crc32_update(s->bit_perfect_crc32, raw_stage, n_bytes);
            s->bit_perfect_bytes_tx += n_bytes;
            ctx->stat_bit_perfect_frames += chunk;
#if defined(DIJUN_DEV_TAP) && (DIJUN_DEV_TAP != 0)
            if (uniodeck_audio_tap_has_client()) {
                (void)uniodeck_audio_tap_submit_raw(s->sample_rate, s->channels, s->bit_width,
                                                    bpf, 0ULL, raw_stage, chunk);
            }
#endif
            blk_peak = 1u;

            if (s->usb_dac_fd >= 0) {
                struct xr_alsa_xferi xf;
                memset(&xf, 0, sizeof(xf));
                xf.buf = raw_stage;
                xf.frames = chunk;
                int irc = ioctl(s->usb_dac_fd, XR_SNDRV_PCM_IOCTL_WRITEI_FRAMES, &xf);
                if (irc < 0 && errno == EPIPE) {
                    (void)ioctl(s->usb_dac_fd, XR_SNDRV_PCM_IOCTL_PREPARE);
                    irc = ioctl(s->usb_dac_fd, XR_SNDRV_PCM_IOCTL_WRITEI_FRAMES, &xf);
                }
                if (irc < 0) {
                    int e = -errno;
                    __atomic_store_n(&ring->read_frames, rd + done, __ATOMIC_RELEASE);
                    s->total_frames += done;
                    ctx->stat_rendered_frames += done;
                    resp->processed_frames = done;
                    resp->avail_frames = (uint32_t)(wr - (rd + done));
                    resp->total_frames = s->total_frames;
                    return e;
                }
            }
        } else if (s->dp_bit_exact_active) {
            /* PATH A2 (MOD11-W5): DP-1 MI2S0 bit-exact s16/s24/s32 & up to 8ch LPCM passthrough.
             * ZERO resampling, ZERO SpatialDap, ZERO speaker HPF/limiter, strict raw_stage bounds. */
            size_t n_bytes = (size_t)chunk * bpf;
            if (__atomic_load_n(&s->muted, __ATOMIC_ACQUIRE) || s->volume_q20 == 0u) {
                memset(raw_stage, 0, n_bytes);
                blk_peak = 0u;
            } else {
                blk_peak = 1u;
            }
            s->bit_perfect_crc32 = xr_crc32_update(s->bit_perfect_crc32, raw_stage, n_bytes);
            s->bit_perfect_bytes_tx += n_bytes;
            ctx->stat_bit_perfect_frames += chunk;
            hw_frames = chunk;
            pcm_write_ptr = raw_stage;
#if defined(DIJUN_DEV_TAP) && (DIJUN_DEV_TAP != 0)
            if (uniodeck_audio_tap_has_client()) {
                (void)uniodeck_audio_tap_submit_raw(s->sample_rate, s->channels, s->bit_width,
                                                    bpf, 0ULL, raw_stage, chunk);
            }
#endif
        } else {
            /* PATH B: Standard S16_LE pipeline (+ 88.2k..384k -> 48kHz anti-aliased SRC when s->sample_rate != hw_sr) */
            int16_t *in_s16 = (int16_t *)raw_stage;
            if (s->sample_rate != hw_sr) {
                hw_frames = (uint32_t)dijun_src48_process_s16(&s->src48, in_s16, chunk,
                                                              src_stage, 2048u,
                                                              s->sample_rate, hw_sr, s->channels);
                stage_buf = src_stage;
            } else {
                hw_frames = chunk;
                stage_buf = in_s16;
            }
            pcm_write_ptr = stage_buf;

            size_t n_samples = (size_t)hw_frames * s->channels;
            uint32_t ring_flags = __atomic_load_n(&ring->stream_flags, __ATOMIC_ACQUIRE);
            bool spk_protected_route = (!enforce_12db) && (ctx->active_out_route == DIJUN_AUDIO_ROUTE_SPEAKER);
            bool wired_headset_route = (ctx->active_out_route == DIJUN_AUDIO_ROUTE_WIRED_HEADSET ||
                                        ctx->active_out_route == DIJUN_AUDIO_ROUTE_WIRED_HEADPHN ||
                                        ctx->active_out_route == DIJUN_AUDIO_ROUTE_USB_HEADSET);
            bool bridge_owns_single_dsp = ((ring_flags & DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP) != 0u);

            if (__atomic_load_n(&s->muted, __ATOMIC_ACQUIRE) || s->volume_q20 == 0u) {
                memset(stage_buf, 0, n_samples * sizeof(int16_t));
            } else if (hw_frames > 0u) {
                if (s->volume_q20 < 1000000u) {
                    int64_t v = (int64_t)s->volume_q20;
                    for (size_t i = 0; i < n_samples; i++) {
                        stage_buf[i] = (int16_t)(((int64_t)stage_buf[i] * v) / 1000000ll);
                    }
                }
#if defined(DIJUN_DEV_TAP) && (DIJUN_DEV_TAP != 0)
                /* Pre-speaker-DSP full-bandwidth 48 kHz S16LE tap (after SRC and volume_q20,
                 * strictly before L/R swap, SpatialDap, 200% boost, 220Hz/115Hz HPF, and limiter). */
                if (uniodeck_audio_tap_has_client()) {
                    (void)uniodeck_audio_tap_submit_s16(hw_sr, s->channels, 0ULL,
                                                        stage_buf, hw_frames);
                }
#endif

                if (ctx->active_out_route == DIJUN_AUDIO_ROUTE_SPEAKER) {
                    /* 1. Landscape 180-deg Pre-Crossover L/R Auto-Swap (unity-gain, safe in BOTH protected & fail-safe modes,
                     *    strictly BEFORE physical HPF crossover & ceilings!) */
                    bool want_swap = (prof.auto_rotate_lr != 0u) && (prof.rotation_deg == 270u);
                    dijun_spk_apply_lr_swap_s16(&s->spk_dsp, stage_buf, hw_frames,
                                                hw_sr, s->channels, want_swap);
                }

                if (spk_protected_route) {
                    /* 2. Dual Sound Effect Backend ("Original Pure Hi-Fi" bypass vs "HyperOS SpatialDap Spatial") */
                    xr_spatial_dap_process_s16(&ctx->spatial_dap, stage_buf, hw_frames,
                                         hw_sr, s->channels,
                                         (cm == DIJUN_AUDIO_MODE_IN_CALL));

                    /* 3. Optional 200% Outdoor Vocal Boost Mode (800 Hz..3.5 kHz, safely before limiter) */
                    if (prof.outdoor_boost_200 != 0u && cm != DIJUN_AUDIO_MODE_IN_CALL) {
                        dijun_spk_apply_outdoor_vocal_boost_s16(&s->spk_dsp, stage_buf, hw_frames,
                                                                hw_sr, s->channels);
                    }

                    /* 4. Physical Asymmetric HPF Crossover (Ch0 Top 220Hz LR4 / Ch1 Bottom 115Hz BW2 @ 48kHz,
                     *    TOP_PRETRIM_GAIN = 1.0f). Skip only if legacy VDI already applied it. */
                    if (bridge_owns_single_dsp || (ring_flags & DIJUN_AUDIO_FLAG_VDI_SPEAKER_HPF) == 0u) {
                        dijun_spk_apply_hpf_and_trim_s16(&s->spk_dsp, stage_buf, hw_frames,
                                                         hw_sr, s->channels);
                    }

                    /* 5. High-Level Dynamic Narrowband PEQ + Single-Layer 1.0 ms Lookahead Soft-Limiter
                     *    (Bottom <= 28000 / Top <= 18860, zero flat-top clipping). */
                    bool vdi_full_cond = (!bridge_owns_single_dsp) &&
                                         ((ring_flags & DIJUN_AUDIO_FLAG_VDI_SPEAKER_COND) != 0u) &&
                                         (s->volume_q20 >= 1000000u);
                    if (!vdi_full_cond) {
                        dijun_spk_apply_dyn_peq_s16(&s->spk_dsp, stage_buf, hw_frames,
                                                    hw_sr, s->channels);
                    }
                    uint64_t sl = dijun_spk_apply_lookahead_limiter_s16(&s->spk_dsp, stage_buf, hw_frames,
                                                                        hw_sr, s->channels,
                                                                        !vdi_full_cond, &blk_peak);
                    s->limiter_env_gain = s->spk_dsp.env_gain;
                    if (sl > 0) ctx->stat_soft_limited_samples += sl;
                    if (blk_peak > ctx->stat_max_speaker_peak) ctx->stat_max_speaker_peak = blk_peak;
                } else if (enforce_12db) {
                    /* (DEF-16): Fail-Safe Speaker Protection when CS35L43 Halo DSP
                     * is NOT verified running on ALSA card 0.
                     * Apply physical asymmetric HPF (220Hz Top / 115Hz Bottom) + soft-limiter
                     * + -6 dB linear fail-safe attenuation (paired with hw Amp Gain <= 10 &
                     * Digital PCM Volume <= 401/-2dB) -> audible, zero clipping, zero coil hazard. */
                    dijun_spk_apply_hpf_and_trim_s16(&s->spk_dsp, stage_buf, hw_frames,
                                                     hw_sr, s->channels);
                    for (size_t i = 0; i < n_samples; i++) {
                        stage_buf[i] = (int16_t)(stage_buf[i] >> 1);
                    }
                    uint64_t sl = dijun_spk_apply_lookahead_limiter_s16(&s->spk_dsp, stage_buf, hw_frames,
                                                                        hw_sr, s->channels,
                                                                        true, &blk_peak);
                    s->limiter_env_gain = s->spk_dsp.env_gain;
                    if (sl > 0) ctx->stat_soft_limited_samples += sl;
                    if (blk_peak > ctx->stat_max_speaker_peak) ctx->stat_max_speaker_peak = blk_peak;
                } else if (wired_headset_route) {
                    /* Wired / non-Bit-Perfect USB headset: optional SpatialDap Spatial, ZERO speaker HPF/limiter */
                    xr_spatial_dap_process_s16(&ctx->spatial_dap, stage_buf, hw_frames,
                                         hw_sr, s->channels,
                                         (cm == DIJUN_AUDIO_MODE_IN_CALL));
                    for (size_t i = 0; i < n_samples; i++) {
                        int32_t m = stage_buf[i] < 0 ? -stage_buf[i] : stage_buf[i];
                        if ((uint32_t)m > blk_peak) blk_peak = (uint32_t)m;
                    }
                } else if (ctx->active_out_route == DIJUN_AUDIO_ROUTE_DP_AUX && !dp_bit_exact) {
                    uint64_t sl = dijun_spk_apply_lookahead_limiter_s16(&s->spk_dsp, stage_buf, hw_frames,
                                                                        hw_sr, s->channels,
                                                                        true, &blk_peak);
                    s->limiter_env_gain = s->spk_dsp.env_gain;
                    if (sl > 0) ctx->stat_soft_limited_samples += sl;
                } else {
                    /* DP-1 bit-exact LPCM / Earpiece / BT pass-through */
                    if (ctx->active_out_route != DIJUN_AUDIO_ROUTE_SPEAKER && s->spk_dsp.initialized) {
                        struct dijun_mute_ramp_state saved_mr = s->spk_dsp.mute_ramp;
                        dijun_spk_dsp_reset(&s->spk_dsp, hw_sr, s->channels);
                        s->spk_dsp.mute_ramp = saved_mr;
                        s->limiter_env_gain = 1.0f;
                    }
                    for (size_t i = 0; i < n_samples; i++) {
                        int32_t m = stage_buf[i] < 0 ? -stage_buf[i] : stage_buf[i];
                        if ((uint32_t)m > blk_peak) blk_peak = (uint32_t)m;
                    }
                }
            }

            /* 6. Click-free 15 ms anti-pop mute/unmute ramp across hotplug & route transitions */
            if (hw_frames > 0u) {
                dijun_mute_ramp_apply_s16(&s->spk_dsp.mute_ramp, stage_buf, hw_frames, s->channels);
                if (s->spk_dsp.mute_ramp.rem_frames > 0u || s->spk_dsp.mute_ramp.gain < 0.9999f) {
                    blk_peak = 0u;
                    for (size_t i = 0; i < n_samples; i++) {
                        int32_t m = stage_buf[i] < 0 ? -stage_buf[i] : stage_buf[i];
                        if ((uint32_t)m > blk_peak) blk_peak = (uint32_t)m;
                    }
                }
            }
        }

        uint32_t prev_peak = __atomic_load_n(&ring->peak_abs_s16, __ATOMIC_RELAXED);
        if (blk_peak > prev_peak)
            __atomic_store_n(&ring->peak_abs_s16, blk_peak, __ATOMIC_RELAXED);

        int write_rc = 0;
        if (s->tinyalsa_pcm && ctx->fn_pcm_writei && hw_frames > 0u) {
            errno = 0;
            int wrc = ctx->fn_pcm_writei(s->tinyalsa_pcm, pcm_write_ptr, hw_frames);
            if (wrc < 0 && ctx->fn_pcm_prepare && (wrc == -EPIPE || errno == EPIPE)) {
                if (s->dp_mi2s0_active) {
                    (void)xr_audio_write_dp_mi2s0_kctl(ctx, s->dp_be_rate_hz, s->dp_be_bits,
                                                       s->dp_be_ch, s->dp_be_pcm_fmt);
                }
                (void)ctx->fn_pcm_prepare(s->tinyalsa_pcm);
                errno = 0;
                wrc = ctx->fn_pcm_writei(s->tinyalsa_pcm, pcm_write_ptr, hw_frames);
            }
            if (wrc < 0) {
                int werr = errno;
                write_rc = (wrc < -1) ? wrc : (werr > 0 ? -werr : -EIO);
                if (s->write_err_log_count < 16u || s->last_write_err != write_rc) {
                    const char *estr = ctx->fn_pcm_get_error
                                           ? ctx->fn_pcm_get_error(s->tinyalsa_pcm)
                                           : strerror(werr);
                    s->write_err_log_count++;
                    s->last_write_err = write_rc;
                    bridge_diag_logf("pcm_writei err sid=%u dev=%u frames=%u ret=%d rc=%d err=%s",
                                     s->stream_id, s->pcm_device_id, chunk, wrc, write_rc,
                                     (estr && estr[0]) ? estr : "unknown");
                }
                __atomic_store_n(&ring->read_frames, rd + done, __ATOMIC_RELEASE);
                s->total_frames += done;
                ctx->stat_rendered_frames += done;
                resp->processed_frames = done;
                resp->avail_frames = (uint32_t)(wr - (rd + done));
                resp->total_frames = s->total_frames;
                return write_rc;
            }
            if (!s->first_write_logged) {
                s->first_write_logged = true;
                bridge_diag_logf("pcm_writei first_ok sid=%u dev=%u frames=%u ret=%d peak=%u guard12db=%d bp=%d",
                                 s->stream_id, s->pcm_device_id, chunk, wrc, blk_peak,
                                 (int)enforce_12db, (int)s->bit_perfect_active);
            }
            /* Mod04 C8: Non-blocking bounded delayed re-probe (every 50 ms, max 6 attempts = 300 ms).
             * Preserves pre_pmu_armed (PCM Source=DSP) + 10 dB clamp across retries without usleep. */
            if (!ctx->mock_mode && !s->is_capture && !s->bit_perfect_active &&
                ctx->active_out_route == DIJUN_AUDIO_ROUTE_SPEAKER &&
                !(ctx->dsp_hw_verified && ctx->smartpa_protected) &&
                !__atomic_load_n(&ctx->post_playback_dsp_reprobed, __ATOMIC_ACQUIRE)) {
                uint64_t now_ms = br_mono_ms();
                bool do_probe = false;
                bool is_final = false;
                uint32_t attempt = 0u;
                uint64_t slot_gen = 0ull;
                size_t slot_idx = XR_DSP_REPROBE_SLOTS;

                pthread_mutex_lock(&g_dsp_reprobe_mu);
                size_t free_idx = XR_DSP_REPROBE_SLOTS;
                size_t oldest_idx = XR_DSP_REPROBE_SLOTS;
                uint64_t oldest_ms = UINT64_MAX;
                for (size_t si = 0; si < XR_DSP_REPROBE_SLOTS; si++) {
                    if (g_dsp_reprobe_slots[si].ctx == ctx) {
                        slot_idx = si;
                        break;
                    }
                    if (g_dsp_reprobe_slots[si].ctx == NULL && free_idx == XR_DSP_REPROBE_SLOTS) {
                        free_idx = si;
                    } else if (g_dsp_reprobe_slots[si].ctx != NULL &&
                               !g_dsp_reprobe_slots[si].probing &&
                               g_dsp_reprobe_slots[si].anchor_ms <= oldest_ms) {
                        oldest_ms = g_dsp_reprobe_slots[si].anchor_ms;
                        oldest_idx = si;
                    }
                }
                if (slot_idx == XR_DSP_REPROBE_SLOTS) {
                    slot_idx = (free_idx < XR_DSP_REPROBE_SLOTS) ? free_idx : oldest_idx;
                    if (slot_idx < XR_DSP_REPROBE_SLOTS) {
                        g_dsp_reprobe_slots[slot_idx].ctx = ctx;
                        g_dsp_reprobe_slots[slot_idx].gen++;
                        g_dsp_reprobe_slots[slot_idx].armed = false;
                        g_dsp_reprobe_slots[slot_idx].probing = false;
                        g_dsp_reprobe_slots[slot_idx].attempts = 0u;
                        g_dsp_reprobe_slots[slot_idx].first_write_ms = 0ull;
                        g_dsp_reprobe_slots[slot_idx].anchor_ms = 0ull;
                    }
                }
                if (slot_idx < XR_DSP_REPROBE_SLOTS && !g_dsp_reprobe_slots[slot_idx].probing) {
                    struct xr_dsp_reprobe_slot *rslot = &g_dsp_reprobe_slots[slot_idx];
                    if (!rslot->armed) {
                        rslot->armed = true;
                        rslot->first_write_ms = now_ms;
                        rslot->anchor_ms = now_ms;
                        rslot->attempts = 0u;
                    } else if (now_ms < rslot->anchor_ms ||
                               (now_ms - rslot->anchor_ms) >= XR_DSP_REPROBE_INTERVAL_MS) {
                        bool window_expired = (now_ms >= rslot->first_write_ms &&
                                               (now_ms - rslot->first_write_ms) >= XR_DSP_REPROBE_MAX_WINDOW_MS);
                        rslot->attempts++;
                        rslot->anchor_ms = now_ms;
                        rslot->probing = true;
                        attempt = rslot->attempts;
                        slot_gen = rslot->gen;
                        is_final = (attempt >= XR_DSP_REPROBE_MAX_ATTEMPTS) || window_expired;
                        if (is_final) {
                            __atomic_store_n(&ctx->post_playback_dsp_reprobed, true, __ATOMIC_RELEASE);
                        }
                        do_probe = true;
                    }
                }
                pthread_mutex_unlock(&g_dsp_reprobe_mu);

                if (do_probe) {
                    if (is_final) {
                        ctx->out_ctl_logged = false;
                    }
                    sync_alsa_out_controls(ctx, DIJUN_AUDIO_ROUTE_SPEAKER);
                    bool unlocked = (ctx->dsp_hw_verified && ctx->smartpa_protected);
                    bool can_retry = (!unlocked) && (!is_final) &&
                                     __atomic_load_n(&ctx->calr_valid, __ATOMIC_ACQUIRE) &&
                                     ctx->dsp_probe.preload_b == 1 &&
                                     ctx->dsp_probe.preload_t == 1 &&
                                     ctx->dsp_probe.fw_prot_b &&
                                     ctx->dsp_probe.fw_prot_t;
                    pthread_mutex_lock(&g_dsp_reprobe_mu);
                    if (g_dsp_reprobe_slots[slot_idx].ctx == ctx &&
                        g_dsp_reprobe_slots[slot_idx].gen == slot_gen) {
                        g_dsp_reprobe_slots[slot_idx].probing = false;
                        if (unlocked || is_final || !can_retry) {
                            g_dsp_reprobe_slots[slot_idx].armed = false;
                            __atomic_store_n(&ctx->post_playback_dsp_reprobed, true, __ATOMIC_RELEASE);
                        }
                    }
                    pthread_mutex_unlock(&g_dsp_reprobe_mu);
                    if (unlocked) {
                        pthread_mutex_lock(&ctx->profile_lock);
                        uint32_t ub_gain = ctx->eff_b_amp_gain;
                        uint32_t ut_gain = ctx->eff_t_amp_gain;
                        pthread_mutex_unlock(&ctx->profile_lock);
                        bridge_diag_logf("alsa_out dsp_reprobe_ok sid=%u attempt=%u/%u smartpa=1 guard12db=0 calr_live=%d/%d b_gain=%u t_gain=%u",
                                         s->stream_id, attempt, XR_DSP_REPROBE_MAX_ATTEMPTS,
                                         ctx->dsp_probe.live_calr_b, ctx->dsp_probe.live_calr_t,
                                         ub_gain, ut_gain);
                    } else if (is_final) {
                        bridge_diag_logf("alsa_out dsp_reprobe_timeout sid=%u attempts=%u/%u fallback=ASPRX1 guard12db=1 reason=%s calr_live=%d/%d",
                                         s->stream_id, attempt, XR_DSP_REPROBE_MAX_ATTEMPTS,
                                         ctx->smartpa_mode_reason[0] ? ctx->smartpa_mode_reason : "UNINIT",
                                         ctx->dsp_probe.live_calr_b, ctx->dsp_probe.live_calr_t);
                    } else if (!can_retry) {
                        ctx->out_ctl_logged = false;
                        bridge_diag_logf("alsa_out dsp_reprobe_abort sid=%u attempt=%u/%u fallback=ASPRX1 guard12db=1 reason=%s",
                                         s->stream_id, attempt, XR_DSP_REPROBE_MAX_ATTEMPTS,
                                         ctx->smartpa_mode_reason[0] ? ctx->smartpa_mode_reason : "UNINIT");
                    }
                    enforce_12db = !unlocked;
                }
            }
        }
        done += chunk;
    }

    __atomic_store_n(&ring->read_frames, rd + done, __ATOMIC_RELEASE);
    s->total_frames += done;
    ctx->stat_rendered_frames += done;

    uint64_t wake_val = 1;
    (void)write(s->evt_fd, &wake_val, sizeof(wake_val));

    resp->processed_frames = done;
    resp->avail_frames = (uint32_t)(wr - (rd + done));
    resp->total_frames = s->total_frames;
    return 0;
}

/* Zero-UB unsigned bit-shift capture frame packer supporting 1..4 real channels
 * and 16/24/32-bit LE packed PCM (never shifts a negative signed integer left,
 * and never copies {l,r} into ch2/ch3 when hw_ch >= 3). */
static void xr_pack_capture_frames(const uint8_t *raw,
                                   uint32_t frames,
                                   uint32_t hw_ch,
                                   uint32_t hw_bits,
                                   uint32_t dst_ch,
                                   uint32_t dst_bits,
                                   uint8_t *dst) {
    if (!raw || !dst || frames == 0u) return;
    if (hw_ch < 1u || hw_ch > XR_AUDIO_CAP_MAX_CH) return;
    if (dst_ch < 1u || dst_ch > XR_AUDIO_CAP_MAX_CH) return;
    uint32_t src_sb = (hw_bits == 32u) ? 4u : ((hw_bits == 24u) ? 3u : 2u);
    uint32_t dst_sb = (dst_bits == 32u) ? 4u : ((dst_bits == 24u) ? 3u : 2u);
    uint32_t hw_bpf = hw_ch * src_sb;
    uint32_t dst_bpf = dst_ch * dst_sb;

    if (hw_ch == dst_ch && src_sb == dst_sb) {
        memcpy(dst, raw, (size_t)frames * dst_bpf);
        return;
    }

    for (uint32_t f = 0u; f < frames; f++) {
        const uint8_t *fr = raw + (size_t)f * hw_bpf;
        int32_t ch_s32[XR_AUDIO_CAP_MAX_CH] = { 0, 0, 0, 0 };
        for (uint32_t c = 0u; c < hw_ch; c++) {
            const uint8_t *sp = fr + (size_t)c * src_sb;
            uint32_t u32 = 0u;
            if (src_sb == 2u) {
                uint32_t u16 = (uint32_t)sp[0] | ((uint32_t)sp[1] << 8u);
                u32 = u16 << 16u;
            } else if (src_sb == 3u) {
                uint32_t u24 = (uint32_t)sp[0] |
                               ((uint32_t)sp[1] << 8u) |
                               ((uint32_t)sp[2] << 16u);
                u32 = u24 << 8u;
            } else {
                u32 = (uint32_t)sp[0] |
                      ((uint32_t)sp[1] << 8u) |
                      ((uint32_t)sp[2] << 16u) |
                      ((uint32_t)sp[3] << 24u);
            }
            memcpy(&ch_s32[c], &u32, sizeof(u32));
        }

        uint8_t *dfr = dst + (size_t)f * dst_bpf;
        for (uint32_t c = 0u; c < dst_ch; c++) {
            int32_t out_s32 = 0;
            if (dst_ch == 1u) {
                int64_t sum = 0;
                for (uint32_t hc = 0u; hc < hw_ch; hc++) {
                    sum += (int64_t)ch_s32[hc];
                }
                int64_t avg = sum / (int64_t)hw_ch;
                if (avg > INT32_MAX) avg = INT32_MAX;
                if (avg < INT32_MIN) avg = INT32_MIN;
                out_s32 = (int32_t)avg;
            } else if (c < hw_ch) {
                out_s32 = ch_s32[c];
            } else if (hw_ch == 1u && dst_ch == 2u) {
                out_s32 = ch_s32[0];
            } else {
                out_s32 = 0;
            }

            uint32_t ou = 0u;
            memcpy(&ou, &out_s32, sizeof(ou));
            uint8_t *dp = dfr + (size_t)c * dst_sb;
            if (dst_sb == 2u) {
                uint16_t o16 = (uint16_t)(ou >> 16u);
                dp[0] = (uint8_t)(o16 & 0xFFu);
                dp[1] = (uint8_t)((o16 >> 8u) & 0xFFu);
            } else if (dst_sb == 3u) {
                dp[0] = (uint8_t)((ou >> 8u) & 0xFFu);
                dp[1] = (uint8_t)((ou >> 16u) & 0xFFu);
                dp[2] = (uint8_t)((ou >> 24u) & 0xFFu);
            } else {
                dp[0] = (uint8_t)(ou & 0xFFu);
                dp[1] = (uint8_t)((ou >> 8u) & 0xFFu);
                dp[2] = (uint8_t)((ou >> 16u) & 0xFFu);
                dp[3] = (uint8_t)((ou >> 24u) & 0xFFu);
            }
        }
    }
}

static void xr_fanout_shared_cap_peers(struct xr_audio_ctx *ctx,
                                       const struct xr_audio_stream *src,
                                       const uint8_t *raw_samples,
                                       uint32_t raw_ch,
                                       uint32_t raw_bits,
                                       uint32_t raw_rate,
                                       const uint8_t *packed_samples,
                                       uint32_t hw_frames) {
    if (hw_frames == 0u || hw_frames > XR_AUDIO_CAP_STAGE_FRAMES) return;
    _Alignas(4) uint8_t peer_stage[XR_AUDIO_CAP_STAGE_FRAMES * XR_AUDIO_CAP_MAX_CH * 4u];
    int16_t peer_decim[260u * XR_AUDIO_CAP_MAX_CH];
    for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
        struct xr_audio_stream *p = &ctx->streams[i];
        if (p == src || !p->in_use || !p->is_capture ||
            !__atomic_load_n(&p->running, __ATOMIC_ACQUIRE) ||
            !p->uses_shared_cap || !p->ring ||
            p->channels < 1u || p->channels > XR_AUDIO_CAP_MAX_CH ||
            p->shm_bytes <= DIJUN_AUDIO_SHM_HEADER_BYTES) {
            continue;
        }
        uint32_t pbits = (p->bit_width == 24u || p->bit_width == 32u) ? p->bit_width : 16u;
        uint32_t pbpf = p->bytes_per_frame;
        if (pbpf != p->channels * (pbits / 8u) || pbpf < 2u || pbpf > 16u) continue;
        if (__atomic_load_n(&p->muted, __ATOMIC_ACQUIRE) ||
            __atomic_load_n(&ctx->mic_muted, __ATOMIC_ACQUIRE)) continue;
        struct dijun_audio_shm_ring *pr = p->ring;
        uint32_t pcap = (uint32_t)((p->shm_bytes - DIJUN_AUDIO_SHM_HEADER_BYTES) / pbpf);
        uint32_t hdr_cap = __atomic_load_n(&pr->capacity_frames, __ATOMIC_RELAXED);
        if (pcap < 512u || (pcap & (pcap - 1u)) != 0u || hdr_cap != pcap) continue;
        uint64_t pwr = __atomic_load_n(&pr->write_frames, __ATOMIC_RELAXED);
        uint64_t prd = __atomic_load_n(&pr->read_frames, __ATOMIC_ACQUIRE);
        uint64_t pused = (pwr >= prd) ? (pwr - prd) : 0u;
        uint32_t pfree = (pused < pcap) ? (uint32_t)(pcap - pused) : 0u;
        if (pfree == 0u) continue;

        uint32_t p_ratio = xr_cap_decim_ratio(raw_rate, p->sample_rate);
        uint32_t ncopy = 0u;
        const uint8_t *copy_src = NULL;

        if (p_ratio > 1u && raw_samples && raw_bits == 16u &&
            raw_ch >= 1u && raw_ch <= XR_AUDIO_CAP_MAX_CH) {
            uint32_t max_in = hw_frames;
            uint32_t cap_out = (pfree < 260u) ? pfree : 260u;
            ncopy = xr_cap_decim_s16(&p->src48, &p->capture_phase,
                                     (const int16_t *)raw_samples, max_in,
                                     peer_decim, cap_out,
                                     raw_rate, p->sample_rate, raw_ch);
            if (ncopy == 0u) continue;
            xr_pack_capture_frames((const uint8_t *)peer_decim, ncopy, raw_ch, 16u,
                                   p->channels, pbits, peer_stage);
            copy_src = peer_stage;
        } else {
            ncopy = (hw_frames <= pfree) ? hw_frames : pfree;
            if (ncopy == 0u) continue;
            if (packed_samples && p->sample_rate == src->sample_rate &&
                p->sample_rate == raw_rate &&
                p->channels == src->channels && pbits == src->bit_width &&
                pbpf == src->bytes_per_frame) {
                copy_src = packed_samples;
            } else if (raw_samples && raw_ch >= 1u && raw_ch <= XR_AUDIO_CAP_MAX_CH) {
                xr_pack_capture_frames(raw_samples, ncopy, raw_ch, raw_bits,
                                       p->channels, pbits, peer_stage);
                copy_src = peer_stage;
            } else {
                memset(peer_stage, 0, (size_t)ncopy * pbpf);
                copy_src = peer_stage;
            }
        }

        uint8_t *pbase = (uint8_t *)pr + DIJUN_AUDIO_SHM_HEADER_BYTES;
        uint32_t pidx = (uint32_t)(pwr & (pcap - 1u));
        uint32_t pfirst = pcap - pidx;
        if (pfirst > ncopy) pfirst = ncopy;
        memcpy(pbase + (size_t)pidx * pbpf, copy_src, (size_t)pfirst * pbpf);
        if (pfirst < ncopy) {
            memcpy(pbase, copy_src + (size_t)pfirst * pbpf,
                   (size_t)(ncopy - pfirst) * pbpf);
        }
        __atomic_store_n(&pr->write_frames, pwr + ncopy, __ATOMIC_RELEASE);
        __atomic_fetch_add(&p->total_frames, (uint64_t)ncopy, __ATOMIC_RELAXED);
        __atomic_fetch_add(&ctx->stat_captured_frames, (uint64_t)ncopy, __ATOMIC_RELAXED);
        uint64_t wake_val = 1;
        (void)write(p->evt_fd, &wake_val, sizeof(wake_val));
    }
}

int xr_audio_pull_capture(struct xr_audio_ctx *ctx, uint32_t stream_id,
                          uint32_t req_frames, struct dijun_audio_xfer_resp *resp) {
    struct xr_audio_stream *s = find_stream(ctx, stream_id);
    if (!s || !s->is_capture || !s->ring || !resp) return -EINVAL;
    if (!__atomic_load_n(&s->running, __ATOMIC_ACQUIRE)) return -EPIPE;

    uint32_t dst_bits = (s->bit_width == 24u || s->bit_width == 32u) ? s->bit_width : 16u;
    uint32_t bpf = s->bytes_per_frame;
    if (s->channels < 1u || s->channels > XR_AUDIO_CAP_MAX_CH ||
        bpf != s->channels * (dst_bits / 8u) || bpf > 16u ||
        s->shm_bytes <= DIJUN_AUDIO_SHM_HEADER_BYTES) {
        return -EPROTO;
    }

    struct dijun_audio_shm_ring *ring = s->ring;
    uint32_t cap = (uint32_t)((s->shm_bytes - DIJUN_AUDIO_SHM_HEADER_BYTES) / bpf);
    uint32_t hdr_cap = __atomic_load_n(&ring->capacity_frames, __ATOMIC_RELAXED);
    uint32_t hdr_bpf = __atomic_load_n(&ring->bytes_per_frame, __ATOMIC_RELAXED);
    if (cap < 512u || (cap & (cap - 1u)) != 0u ||
        hdr_cap != cap || hdr_bpf != bpf) {
        return -EPROTO;
    }
    const bool locked_shared = s->uses_shared_cap;
    if (locked_shared) {
        pthread_mutex_lock(&ctx->cap_hw_lock);
        if (!s->in_use || !__atomic_load_n(&s->running, __ATOMIC_ACQUIRE)) {
            pthread_mutex_unlock(&ctx->cap_hw_lock);
            return -EPIPE;
        }
    }
    uint64_t wr = __atomic_load_n(&ring->write_frames, __ATOMIC_RELAXED);
    uint64_t rd = __atomic_load_n(&ring->read_frames, __ATOMIC_ACQUIRE);
    uint64_t used = (wr >= rd) ? (wr - rd) : 0;
    uint32_t free_space = (used < cap) ? (uint32_t)(cap - used) : 0u;

    uint32_t to_produce = req_frames;
    if (to_produce == 0 || to_produce > free_space) to_produce = free_space;
    /* If sibling fan-out already filled enough frames for req_frames, return immediately! */
    if (req_frames > 0u && used >= req_frames) {
        resp->processed_frames = 0u;
        resp->avail_frames = (uint32_t)used;
        resp->total_frames = __atomic_load_n(&s->total_frames, __ATOMIC_RELAXED);
        if (locked_shared) pthread_mutex_unlock(&ctx->cap_hw_lock);
        return 0;
    }
    if (req_frames > 0u && used > 0u && req_frames > used) {
        to_produce = (uint32_t)(req_frames - used);
        if (to_produce > free_space) to_produce = free_space;
    }

    uint8_t *ring_base = (uint8_t *)ring + DIJUN_AUDIO_SHM_HEADER_BYTES;
    _Alignas(4) uint8_t stage_raw[XR_AUDIO_CAP_STAGE_FRAMES * XR_AUDIO_CAP_MAX_CH * 4u];
    _Alignas(4) uint8_t usb_raw[XR_AUDIO_CAP_STAGE_FRAMES * XR_AUDIO_CAP_MAX_CH * 4u];
    int16_t decim_s16[260u * XR_AUDIO_CAP_MAX_CH];
    static const int16_t k_sine16[16] = {
        0, 1534, 2834, 3703, 4008, 3703, 2834, 1534,
        0, -1534, -2834, -3703, -4008, -3703, -2834, -1534
    };

    uint32_t decim_ratio = (s->tinyalsa_pcm && ctx->fn_pcm_readi)
                               ? xr_cap_decim_ratio(s->hw_sample_rate, s->sample_rate)
                               : 1u;
    uint32_t max_out_chunk = XR_AUDIO_CAP_STAGE_FRAMES / decim_ratio;
    if (max_out_chunk == 0u) max_out_chunk = 1u;

    uint32_t done = 0;
    while (done < to_produce) {
        uint32_t chunk = to_produce - done;
        if (chunk > max_out_chunk) chunk = max_out_chunk;

        bool s_muted = __atomic_load_n(&s->muted, __ATOMIC_ACQUIRE);
        bool g_muted = __atomic_load_n(&ctx->mic_muted, __ATOMIC_ACQUIRE);
        bool mute_all = s->is_incall_rec ? s_muted : (g_muted || s_muted);
        if (mute_all) {
            memset(stage_raw, 0, (size_t)chunk * bpf);
        } else if (s->usb_adc_fd >= 0) {
            uint32_t hw_ch = (s->usb_adc_hw_ch >= 1u && s->usb_adc_hw_ch <= XR_AUDIO_CAP_MAX_CH)
                                 ? s->usb_adc_hw_ch : s->channels;
            uint32_t hw_bits = (s->usb_adc_hw_bits == 24u || s->usb_adc_hw_bits == 32u)
                                   ? s->usb_adc_hw_bits : 16u;
            uint32_t sb = hw_bits / 8u;
            uint32_t hw_bpf = hw_ch * sb;
            struct stat st;
            uint32_t got_hw = 0u;
            if (fstat(s->usb_adc_fd, &st) == 0 && S_ISREG(st.st_mode)) {
                ssize_t nr = xr_read_small_fd(s->usb_adc_fd, usb_raw, (size_t)chunk * hw_bpf);
                if (nr > 0) got_hw = (uint32_t)((size_t)nr / hw_bpf);
            } else {
                struct xr_alsa_xferi xf;
                memset(&xf, 0, sizeof(xf));
                xf.buf = usb_raw;
                xf.frames = chunk;
                int irc = ioctl(s->usb_adc_fd, XR_SNDRV_PCM_IOCTL_READI_FRAMES, &xf);
                if (irc < 0 && errno == EPIPE) {
                    (void)ioctl(s->usb_adc_fd, XR_SNDRV_PCM_IOCTL_PREPARE);
                    irc = ioctl(s->usb_adc_fd, XR_SNDRV_PCM_IOCTL_READI_FRAMES, &xf);
                }
                if (irc >= 0 && xf.result > 0) {
                    got_hw = ((uint64_t)xf.result <= chunk) ? (uint32_t)xf.result : chunk;
                }
            }
            if (got_hw == 0u) {
                memset(stage_raw, 0, (size_t)chunk * bpf);
            } else {
                if (got_hw < chunk) {
                    memset(usb_raw + (size_t)got_hw * hw_bpf, 0, (size_t)(chunk - got_hw) * hw_bpf);
                }
                xr_pack_capture_frames(usb_raw, chunk, hw_ch, hw_bits,
                                       s->channels, dst_bits, stage_raw);
            }
        } else if (s->tinyalsa_pcm && ctx->fn_pcm_readi) {
            uint32_t hw_ch = (s->usb_adc_card_idx >= 1 && s->usb_adc_hw_ch >= 1u &&
                              s->usb_adc_hw_ch <= XR_AUDIO_CAP_MAX_CH)
                                 ? s->usb_adc_hw_ch
                                 : s->channels;
            uint32_t hw_chunk = chunk * decim_ratio;
            errno = 0;
            int n_read = ctx->fn_pcm_readi(s->tinyalsa_pcm, usb_raw, hw_chunk);
            if (n_read < 0 && ctx->fn_pcm_prepare && (n_read == -EPIPE || errno == EPIPE)) {
                (void)ctx->fn_pcm_prepare(s->tinyalsa_pcm);
                errno = 0;
                n_read = ctx->fn_pcm_readi(s->tinyalsa_pcm, usb_raw, hw_chunk);
            }
            if (n_read <= 0) {
                memset(usb_raw, 0, (size_t)hw_chunk * hw_ch * 2u);
                if (decim_ratio > 1u) {
                    (void)xr_cap_decim_s16(&s->src48, &s->capture_phase,
                                           (const int16_t *)usb_raw, hw_chunk,
                                           decim_s16, chunk,
                                           s->hw_sample_rate, s->sample_rate, hw_ch);
                }
                memset(stage_raw, 0, (size_t)chunk * bpf);
            } else {
                uint32_t nr_f = ((uint32_t)n_read <= hw_chunk) ? (uint32_t)n_read : hw_chunk;
                if (nr_f < hw_chunk) {
                    memset(usb_raw + (size_t)nr_f * hw_ch * 2u, 0,
                           (size_t)(hw_chunk - nr_f) * hw_ch * 2u);
                }
                if (decim_ratio > 1u) {
                    uint32_t dec_out = xr_cap_decim_s16(&s->src48, &s->capture_phase,
                                                        (const int16_t *)usb_raw, hw_chunk,
                                                        decim_s16, chunk,
                                                        s->hw_sample_rate, s->sample_rate, hw_ch);
                    if (dec_out < chunk) {
                        memset(decim_s16 + (size_t)dec_out * hw_ch, 0,
                               (size_t)(chunk - dec_out) * hw_ch * sizeof(int16_t));
                    }
                    xr_pack_capture_frames((const uint8_t *)decim_s16, chunk, hw_ch, 16u,
                                           s->channels, dst_bits, stage_raw);
                } else {
                    xr_pack_capture_frames(usb_raw, chunk, hw_ch, 16u,
                                           s->channels, dst_bits, stage_raw);
                }
            }
            if (locked_shared) {
                xr_fanout_shared_cap_peers(ctx, s, usb_raw, hw_ch, 16u, s->hw_sample_rate,
                                           (decim_ratio == 1u) ? stage_raw : NULL, hw_chunk);
            }
        } else if (s->is_incall_rec) {
            /* Track D ADSP bidirectional silent incall-rec offline simulation (zero remote beep) */
            static const int16_t k_dl_voice[16] = {
                0, 900, 1700, 2200, 2400, 2200, 1700, 900,
                0, -900, -1700, -2200, -2400, -2200, -1700, -900
            };
            for (uint32_t f = 0; f < chunk; f++) {
                int32_t dl = k_dl_voice[(s->capture_phase + f) & 15u];
                int32_t ul = g_muted ? 0 : (k_sine16[(s->capture_phase + f * 2u) & 15u] / 2);
                int16_t mixed = (int16_t)(dl + ul);
                if (s->channels == 2u) {
                    int16_t dl16 = (int16_t)dl;
                    int16_t ul16 = (int16_t)ul;
                    memcpy(stage_raw + (size_t)f * 4u + 0u, &dl16, sizeof(dl16));
                    memcpy(stage_raw + (size_t)f * 4u + 2u, &ul16, sizeof(ul16));
                } else {
                    memcpy(stage_raw + (size_t)f * 2u, &mixed, sizeof(mixed));
                }
            }
            s->capture_phase = (s->capture_phase + chunk) & 15u;
        } else {
            int16_t mock_s16[XR_AUDIO_CAP_STAGE_FRAMES * XR_AUDIO_CAP_MAX_CH];
            for (uint32_t f = 0; f < chunk; f++) {
                for (uint32_t c = 0; c < s->channels; c++) {
                    uint32_t ph = (c < 2u) ? ((s->capture_phase + f) & 15u)
                                           : ((s->capture_phase + f + c * 3u) & 15u);
                    mock_s16[f * s->channels + c] = k_sine16[ph];
                }
            }
            xr_pack_capture_frames((const uint8_t *)mock_s16, chunk, s->channels, 16u,
                                   s->channels, dst_bits, stage_raw);
            s->capture_phase = (s->capture_phase + chunk) & 15u;
            if (locked_shared) {
                xr_fanout_shared_cap_peers(ctx, s, (const uint8_t *)mock_s16, s->channels, 16u,
                                           s->sample_rate, stage_raw, chunk);
            }
        }

        uint32_t idx = (uint32_t)((wr + done) & (cap - 1u));
        uint32_t first = cap - idx;
        if (first > chunk) first = chunk;
        memcpy(ring_base + (size_t)idx * bpf, stage_raw, (size_t)first * bpf);
        if (first < chunk) {
            memcpy(ring_base, stage_raw + (size_t)first * bpf,
                   (size_t)(chunk - first) * bpf);
        }
        done += chunk;
    }

    __atomic_store_n(&ring->write_frames, wr + done, __ATOMIC_RELEASE);
    uint64_t new_total = __atomic_add_fetch(&s->total_frames, (uint64_t)done, __ATOMIC_RELAXED);
    __atomic_fetch_add(&ctx->stat_captured_frames, (uint64_t)done, __ATOMIC_RELAXED);
    if (s->is_incall_rec) {
        ctx->stat_incall_rec_frames += done;
    }
    if (locked_shared) pthread_mutex_unlock(&ctx->cap_hw_lock);

    uint64_t wake_val = 1;
    (void)write(s->evt_fd, &wake_val, sizeof(wake_val));

    resp->processed_frames = done;
    resp->avail_frames = (uint32_t)((wr + done) - rd);
    resp->total_frames = new_total;
    return 0;
}

static void xr_activate_alsa_incall_fallback(struct xr_audio_ctx *ctx) {
    if (!ctx) return;
    ctx->aidl_incall_active = false;
    if (ctx->active_out_route == DIJUN_AUDIO_ROUTE_SPEAKER &&
        ctx->active_in_route == DIJUN_AUDIO_ROUTE_BUILTIN_MIC) {
        ctx->active_in_route = DIJUN_AUDIO_ROUTE_BACK_MIC;
    } else if (ctx->active_out_route == DIJUN_AUDIO_ROUTE_EARPIECE &&
               ctx->active_in_route == DIJUN_AUDIO_ROUTE_BACK_MIC) {
        ctx->active_in_route = DIJUN_AUDIO_ROUTE_BUILTIN_MIC;
    }
    if (ctx->ar_handle && ctx->fn_ar_apply_and_update) {
        (void)ctx->fn_ar_apply_and_update(ctx->ar_handle, "playback incall voice out");
        (void)ctx->fn_ar_apply_and_update(ctx->ar_handle, "record incall voice in");
    }
    apply_voice_xml_route_out(ctx, out_route_to_xml_path(ctx->active_out_route, false, true),
                              out_route_to_voice_dev_path(ctx->active_out_route));
    apply_voice_xml_route_in(ctx, in_route_to_xml_path(ctx->active_in_route, true),
                             in_route_to_dev_path(ctx->active_in_route));
    if (!ctx->mock_mode && ctx->fn_pcm_open) {
        struct tinyalsa_pcm_config vcfg = {
            .channels = 2u,
            .rate = 48000u,
            .period_size = 960u,
            .period_count = 2u,
            .format = TINYALSA_PCM_FORMAT_S16,
        };
        if (!ctx->incall_rx_pcm) {
            ctx->incall_rx_pcm = ctx->fn_pcm_open(0, 6u, TINYALSA_PCM_OUT, &vcfg);
            if (ctx->incall_rx_pcm && ctx->fn_pcm_is_ready && ctx->fn_pcm_is_ready(ctx->incall_rx_pcm) &&
                ctx->fn_pcm_prepare) {
                (void)ctx->fn_pcm_prepare(ctx->incall_rx_pcm);
            }
        }
        if (!ctx->incall_tx_pcm) {
            ctx->incall_tx_pcm = ctx->fn_pcm_open(0, 6u, TINYALSA_PCM_IN, &vcfg);
            if (ctx->incall_tx_pcm && ctx->fn_pcm_is_ready && ctx->fn_pcm_is_ready(ctx->incall_tx_pcm) &&
                ctx->fn_pcm_prepare) {
                (void)ctx->fn_pcm_prepare(ctx->incall_tx_pcm);
            }
        }
    }
    ctx->fk_incall_active = true;
    bridge_diag_logf("alsa_incall_fallback active route_out=%u route_in=%u rx_pcm=%d tx_pcm=%d",
                     ctx->active_out_route, ctx->active_in_route,
                     ctx->incall_rx_pcm != NULL ? 1 : 0, ctx->incall_tx_pcm != NULL ? 1 : 0);
}

int xr_audio_set_route(struct xr_audio_ctx *ctx, uint32_t route_id) {
    if (!ctx || !ctx->initialized) return -EINVAL;
    bool in_call = (__atomic_load_n(&ctx->call_mode, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_MODE_IN_CALL);
    if (route_id >= 1u && route_id <= DIJUN_AUDIO_ROUTE_DP_AUX) {
        if (in_call && route_id == DIJUN_AUDIO_ROUTE_DP_AUX) {
            bridge_diag_logf("set_route reject dp_aux during active IN_CALL");
            return -EBUSY;
        }
        uint32_t prev_out_route = ctx->active_out_route;
        ctx->active_out_route = route_id;
        if (prev_out_route != route_id &&
            (prev_out_route == DIJUN_AUDIO_ROUTE_SPEAKER ||
             route_id == DIJUN_AUDIO_ROUTE_SPEAKER)) {
            xr_audio_reset_dsp_reprobe_state(ctx, true);
        }
        if (route_id == DIJUN_AUDIO_ROUTE_DP_AUX) {
            refresh_dp_audio_policy_if_changed(ctx, true);
        } else if (route_id == DIJUN_AUDIO_ROUTE_USB_HEADSET) {
            const char *dac_root = getenv("DIJUN_USB_DAC_SYSROOT");
            struct xr_usb_dac_caps caps;
            memset(&caps, 0, sizeof(caps));
            caps.card_idx = -1;
            if (xr_usb_dac_probe_caps(dac_root, &caps) == 0) {
                pthread_mutex_lock(&ctx->profile_lock);
                ctx->usb_dac_caps = caps;
                pthread_mutex_unlock(&ctx->profile_lock);
            }
        }
        if (in_call && ctx->aidl_incall_active) {
            int prc = xr_bndk_set_telephony_patch(ctx, route_id);
            if (prc != 0) {
                bridge_diag_logf("bndk mid-call patch failed route=%u rc=%d -> fallback ALSA dev=6",
                                 route_id, prc);
                (void)xr_bndk_reset_telephony_patch(ctx);
                xr_activate_alsa_incall_fallback(ctx);
            }
        } else if (in_call) {
            apply_voice_xml_route_out(ctx, out_route_to_xml_path(route_id, false, true),
                                      out_route_to_voice_dev_path(route_id));
            if (route_id == DIJUN_AUDIO_ROUTE_SPEAKER &&
                ctx->active_in_route == DIJUN_AUDIO_ROUTE_BUILTIN_MIC) {
                ctx->active_in_route = DIJUN_AUDIO_ROUTE_BACK_MIC;
                apply_voice_xml_route_in(ctx, in_route_to_xml_path(ctx->active_in_route, true),
                                         in_route_to_dev_path(ctx->active_in_route));
            } else if (route_id == DIJUN_AUDIO_ROUTE_EARPIECE &&
                       ctx->active_in_route == DIJUN_AUDIO_ROUTE_BACK_MIC) {
                ctx->active_in_route = DIJUN_AUDIO_ROUTE_BUILTIN_MIC;
                apply_voice_xml_route_in(ctx, in_route_to_xml_path(ctx->active_in_route, true),
                                         in_route_to_dev_path(ctx->active_in_route));
            }
        } else {
            apply_xml_route_out_all_active(ctx, route_id);
        }

        pthread_mutex_lock(&ctx->profile_lock);
        uint32_t ramp_ms = ctx->profile.headset_mute_ramp_ms;
        bool was_armed = ctx->pre_route_mute_armed;
        ctx->pre_route_mute_armed = false;
        pthread_mutex_unlock(&ctx->profile_lock);
        if (ramp_ms == 0u) ramp_ms = 15u;

        for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
            if (ctx->streams[i].in_use && !ctx->streams[i].is_capture) {
                if (ctx->streams[i].ring) {
                    __atomic_store_n(&ctx->streams[i].ring->route_id, route_id, __ATOMIC_RELEASE);
                }
                if (prev_out_route != route_id || was_armed) {
                    uint32_t dsp_sr = ctx->streams[i].hw_sample_rate
                                          ? ctx->streams[i].hw_sample_rate
                                          : ctx->streams[i].sample_rate;
                    ctx->streams[i].limiter_env_gain = 1.0f;
                    dijun_spk_dsp_reset(&ctx->streams[i].spk_dsp,
                                        dsp_sr,
                                        ctx->streams[i].channels);
                    /* Smooth anti-pop fade-in from 0.0 -> 1.0 over ramp_ms after physical route switch */
                    ctx->streams[i].spk_dsp.mute_ramp.gain = 0.0f;
                    dijun_mute_ramp_trigger(&ctx->streams[i].spk_dsp.mute_ramp, false,
                                            ramp_ms, dsp_sr);
                }
            }
        }
        xr_audio_write_runtime_state(ctx);
        return 0;
    }
    if (route_id >= DIJUN_AUDIO_ROUTE_BUILTIN_MIC && route_id <= DIJUN_AUDIO_ROUTE_BT_SCO_MIC) {
        if (ctx->active_in_route == route_id && ctx->active_path_in[0] != '\0' && !in_call) {
            /* Idempotent fast return: prevents CAMCORDER (src=128) zoom/extra-param storms
             * from repeatedly resetting/re-applying ALSA capture mixer paths mid-recording. */
            for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
                if (ctx->streams[i].in_use && ctx->streams[i].is_capture && ctx->streams[i].ring)
                    __atomic_store_n(&ctx->streams[i].ring->route_id, route_id, __ATOMIC_RELEASE);
            }
            return 0;
        }
        ctx->active_in_route = route_id;
        if (in_call && ctx->aidl_incall_active) {
            /* audio.service-aidl ResourceManager owns voice mic pairing during AIDL IN_CALL */
        } else if (in_call) {
            apply_voice_xml_route_in(ctx, in_route_to_xml_path(route_id, true),
                                     in_route_to_dev_path(route_id));
        } else {
            apply_xml_route_in(ctx, in_route_to_xml_path(route_id, false),
                               in_route_to_dev_path(route_id));
        }
        for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
            if (ctx->streams[i].in_use && ctx->streams[i].is_capture && ctx->streams[i].ring)
                __atomic_store_n(&ctx->streams[i].ring->route_id, route_id, __ATOMIC_RELEASE);
        }
        xr_audio_write_runtime_state(ctx);
        return 0;
    }
    return -EINVAL;
}

int xr_audio_set_call_mode(struct xr_audio_ctx *ctx, uint32_t call_mode) {
    if (!ctx || !ctx->initialized) return -EINVAL;
    if (call_mode > DIJUN_AUDIO_MODE_IN_COMMUNICATION) return -EINVAL;

    uint32_t prev = __atomic_load_n(&ctx->call_mode, __ATOMIC_ACQUIRE);
    __atomic_store_n(&ctx->call_mode, call_mode, __ATOMIC_RELEASE);
    if (prev != call_mode) {
        for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
            if (ctx->streams[i].in_use && !ctx->streams[i].is_capture) {
                uint32_t dsp_sr = ctx->streams[i].hw_sample_rate
                                      ? ctx->streams[i].hw_sample_rate
                                      : ctx->streams[i].sample_rate;
                ctx->streams[i].limiter_env_gain = 1.0f;
                dijun_spk_dsp_reset(&ctx->streams[i].spk_dsp,
                                    dsp_sr,
                                    ctx->streams[i].channels);
            }
        }
        /* BUG-AUD-1L: Suspend/resume BT A2DP Offload & LHDC V5 across BOTH IN_CALL(2) and VoIP IN_COMMUNICATION(3) */
        xr_btaudio_offload_on_call_mode_change(&ctx->bt_offload, ctx, call_mode);
        if (call_mode == DIJUN_AUDIO_MODE_IN_CALL || call_mode == DIJUN_AUDIO_MODE_IN_COMMUNICATION) {
            pthread_mutex_lock(&ctx->bt_lhdcv5.lock);
            bool was_lhdc_active = ctx->bt_lhdcv5.active;
            pthread_mutex_unlock(&ctx->bt_lhdcv5.lock);
            if (was_lhdc_active) {
                ctx->bt_lhdcv5_suspended_by_call = true;
            }
            xr_btaudio_lhdcv5_on_call_mode_change(&ctx->bt_lhdcv5, call_mode);
        } else if (call_mode == DIJUN_AUDIO_MODE_NORMAL && ctx->bt_lhdcv5_suspended_by_call) {
            ctx->bt_lhdcv5_suspended_by_call = false;
            pthread_mutex_lock(&ctx->bt_lhdcv5.lock);
            bool want_reopen = (!ctx->bt_lhdcv5.active &&
                                ctx->bt_lhdcv5.fallback_engaged &&
                                ctx->bt_lhdcv5.fallback_reason == DIJUN_BT_FALLBACK_IN_CALL_BUSY &&
                                ctx->saved_lhdcv5_open_req.cfg.sample_rate_hz != 0u);
            struct dijun_bt_lhdcv5_open_req rreq = ctx->saved_lhdcv5_open_req;
            pthread_mutex_unlock(&ctx->bt_lhdcv5.lock);
            if (want_reopen) {
                (void)xr_btaudio_lhdcv5_open(&ctx->bt_lhdcv5, ctx, &rreq, NULL);
            }
        }
    }

    if (call_mode == DIJUN_AUDIO_MODE_IN_CALL && prev != DIJUN_AUDIO_MODE_IN_CALL) {
        bool aidl_ok = false;
        if (!ctx->mock_mode && xr_bndk_ensure_ready(ctx)) {
            if (!has_stream_dir(ctx, false, true)) reset_xml_route_out(ctx);
            if (!has_stream_dir(ctx, true, true))  reset_xml_route_in(ctx);
            int patch_rc = xr_bndk_set_telephony_patch(ctx, ctx->active_out_route);
            int mode_rc  = (patch_rc == 0)
                               ? xr_bndk_switch_audio_mode(ctx, DIJUN_AUDIO_MODE_IN_CALL)
                               : -ENOTCONN;
            if (patch_rc == 0 && mode_rc == 0) {
                (void)xr_bndk_set_voice_volume(ctx, (float)ctx->voice_vol_q20 / 1000000.0f);
                if (__atomic_load_n(&ctx->mic_muted, __ATOMIC_ACQUIRE)) (void)xr_bndk_set_mic_mute(ctx, true);
                ctx->aidl_incall_active = true;
                ctx->fk_incall_active = true;
                aidl_ok = true;
            } else {
                if (patch_rc == 0) {
                    (void)xr_bndk_reset_telephony_patch(ctx);
                }
                bridge_diag_logf("bndk IN_CALL incomplete patch_rc=%d mode_rc=%d -> fallback ALSA dev=6",
                                 patch_rc, mode_rc);
            }
        }
        if (!aidl_ok) {
            xr_activate_alsa_incall_fallback(ctx);
        }
    } else if (call_mode != DIJUN_AUDIO_MODE_IN_CALL && prev == DIJUN_AUDIO_MODE_IN_CALL) {
        if (ctx->aidl_incall_active) {
            (void)xr_bndk_switch_audio_mode(ctx, (int32_t)call_mode);
            (void)xr_bndk_reset_telephony_patch(ctx);
            ctx->aidl_incall_active = false;
            ctx->fk_incall_active = false;
        } else {
            if (ctx->incall_tx_pcm && ctx->fn_pcm_close) {
                ctx->fn_pcm_close(ctx->incall_tx_pcm);
                ctx->incall_tx_pcm = NULL;
            }
            if (ctx->incall_rx_pcm && ctx->fn_pcm_close) {
                ctx->fn_pcm_close(ctx->incall_rx_pcm);
                ctx->incall_rx_pcm = NULL;
            }
            reset_voice_xml_routes(ctx);
            if (ctx->ar_handle && ctx->fn_ar_reset_and_update) {
                (void)ctx->fn_ar_reset_and_update(ctx->ar_handle, "playback incall voice out");
                (void)ctx->fn_ar_reset_and_update(ctx->ar_handle, "record incall voice in");
            }
            ctx->fk_incall_active = false;
            if (has_stream_dir(ctx, false, false)) {
                /* reset_voice_xml_routes() may have torn down the shared physical BE (e.g.
                 * wired headset/earpiece); reset any stale FE paths and clear cached BE name
                 * so apply_xml_route_out_all_active() unconditionally re-enables BE + all FEs. */
                reset_all_fe_paths_out(ctx);
                ctx->active_dev_out[0] = '\0';
                apply_xml_route_out_all_active(ctx, ctx->active_out_route);
            } else {
                reset_xml_route_out(ctx);
            }
            if (has_stream_dir(ctx, true, false)) {
                apply_xml_route_in(ctx, in_route_to_xml_path(ctx->active_in_route, false),
                                   in_route_to_dev_path(ctx->active_in_route));
            } else {
                reset_xml_route_in(ctx);
            }
        }
    } else if (prev != call_mode && !ctx->mock_mode && xr_bndk_ensure_ready(ctx)) {
        (void)xr_bndk_switch_audio_mode(ctx, (int32_t)call_mode);
    }

    /* SENS-BUG-02: Always flush call_mode (0/1/2/3) & routes to audio_runtime.state in real time */
    xr_audio_write_runtime_state(ctx);
    return 0;
}

/* ---------------- Post-W48 Audio Profile, Anti-Pop Mute & USB DAC APIs ---------------- */

int xr_audio_set_profile(struct xr_audio_ctx *ctx, const struct dijun_audio_profile_cfg *cfg) {
    if (!ctx || !ctx->initialized || !cfg) return -EINVAL;
    if (cfg->sound_mode > DIJUN_SOUND_MODE_SPATIAL_DAP) return -EINVAL;
    if (cfg->rotation_deg != 0u && cfg->rotation_deg != 90u &&
        cfg->rotation_deg != 180u && cfg->rotation_deg != 270u) {
        return -EINVAL;
    }
    if (cfg->headset_mute_ramp_ms > 100u) return -EINVAL;

    pthread_mutex_lock(&ctx->profile_lock);
    ctx->profile.speaker_full_power   = cfg->speaker_full_power ? 1u : 0u;
    ctx->profile.outdoor_boost_200    = cfg->outdoor_boost_200 ? 1u : 0u;
    ctx->profile.sound_mode           = cfg->sound_mode;
    ctx->profile.auto_rotate_lr       = cfg->auto_rotate_lr ? 1u : 0u;
    ctx->profile.rotation_deg         = cfg->rotation_deg;
    ctx->profile.usb_dac_bit_perfect  = cfg->usb_dac_bit_perfect ? 1u : 0u;
    ctx->profile.usb_dac_dop_dsd      = cfg->usb_dac_dop_dsd ? 1u : 0u;
    ctx->profile.headset_mute_ramp_ms = cfg->headset_mute_ramp_ms ? cfg->headset_mute_ramp_ms : 15u;
    struct dijun_audio_profile_cfg snap = ctx->profile;
    xr_audio_compute_speaker_hw_gains_locked(ctx);
    pthread_mutex_unlock(&ctx->profile_lock);

    (void)xr_spatial_dap_set_mode(&ctx->spatial_dap, snap.sound_mode);
    if (ctx->active_out_route == DIJUN_AUDIO_ROUTE_SPEAKER) {
        sync_alsa_out_controls(ctx, DIJUN_AUDIO_ROUTE_SPEAKER);
    }
    xr_audio_write_runtime_state(ctx);
    bridge_diag_logf("set_profile full_pwr=%u outdoor200=%u sound_mode=%u rot=%u auto_lr=%u usb_bp=%u",
                     snap.speaker_full_power, snap.outdoor_boost_200,
                     snap.sound_mode, snap.rotation_deg,
                     snap.auto_rotate_lr, snap.usb_dac_bit_perfect);
    return 0;
}

void xr_audio_get_profile(struct xr_audio_ctx *ctx, struct dijun_audio_profile_cfg *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!ctx || !ctx->initialized) return;

    pthread_mutex_lock(&ctx->profile_lock);
    xr_audio_compute_speaker_hw_gains_locked(ctx);
    *out = ctx->profile;
    out->active_b_amp_gain  = ctx->eff_b_amp_gain;
    out->active_t_amp_gain  = ctx->eff_t_amp_gain;
    out->active_b_dig_vol   = ctx->eff_b_dig_vol;
    out->active_t_dig_vol   = ctx->eff_t_dig_vol;
    out->calr_valid         = __atomic_load_n(&ctx->calr_valid, __ATOMIC_RELAXED) ? 1u : 0u;
    pthread_mutex_unlock(&ctx->profile_lock);

    out->spatial_dap_engine_state = xr_spatial_dap_get_engine_state(&ctx->spatial_dap);
    out->lr_swapped_active  = (out->auto_rotate_lr != 0u && out->rotation_deg == 270u) ? 1u : 0u;
}

int xr_audio_pre_route_mute(struct xr_audio_ctx *ctx, const struct dijun_audio_preroute_mute_req *req) {
    if (!ctx || !ctx->initialized || !req) return -EINVAL;
    bool mute_down = ((req->flags & 1u) != 0u);

    pthread_mutex_lock(&ctx->profile_lock);
    uint32_t rms = req->ramp_ms ? req->ramp_ms : ctx->profile.headset_mute_ramp_ms;
    ctx->pre_route_mute_armed = mute_down;
    pthread_mutex_unlock(&ctx->profile_lock);
    if (rms == 0u) rms = 15u;
    if (rms > 100u) rms = 100u;

    for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
        if (ctx->streams[i].in_use && !ctx->streams[i].is_capture && !ctx->streams[i].bit_perfect_active) {
            dijun_mute_ramp_trigger(&ctx->streams[i].spk_dsp.mute_ramp,
                                    mute_down, rms, ctx->streams[i].sample_rate);
        }
    }
    __atomic_fetch_add(&ctx->stat_preroute_mutes, 1u, __ATOMIC_RELAXED);
    bridge_diag_logf("pre_route_mute mute_down=%d ramp_ms=%u next_route=%u",
                     (int)mute_down, rms, req->next_route_id);
    return 0;
}

int xr_audio_get_usb_dac_state(struct xr_audio_ctx *ctx, struct dijun_usb_dac_state_resp *out) {
    if (!ctx || !ctx->initialized || !out) return -EINVAL;
    memset(out, 0, sizeof(*out));
    out->card_idx = -1;

    const char *dac_root = getenv("DIJUN_USB_DAC_SYSROOT");
    struct xr_usb_dac_caps probed;
    memset(&probed, 0, sizeof(probed));
    probed.card_idx = -1;
    if (!ctx->mock_mode || (dac_root && dac_root[0] != '\0')) {
        (void)xr_usb_dac_probe_caps(dac_root, &probed);
    }

    pthread_mutex_lock(&ctx->profile_lock);
    if (probed.connected || !ctx->mock_mode || (dac_root && dac_root[0] != '\0')) {
        ctx->usb_dac_caps = probed;
    }
    struct xr_usb_dac_caps caps = ctx->usb_dac_caps;
    struct xr_usb_dac_hw_plan plan = ctx->active_dac_plan;
    pthread_mutex_unlock(&ctx->profile_lock);

    out->connected           = caps.connected ? 1u : 0u;
    out->card_idx            = caps.card_idx;
    out->bit_perfect_active  = plan.bit_perfect ? 1u : 0u;
    out->active_rate_hz      = plan.bit_perfect ? plan.rate_hz : 0u;
    out->active_bits         = plan.bit_perfect ? plan.bit_width : 0u;
    out->active_alsa_fmt     = plan.bit_perfect ? plan.alsa_fmt : 0u;
    out->dop_dsd_active      = plan.bit_perfect ? plan.dop_dsd_rate : 0u;
    out->supported_rate_mask = caps.supported_rate_mask;
    out->supported_fmt_mask  = caps.supported_fmt_mask;
    out->max_rate_hz         = caps.max_rate_hz;
    snprintf(out->card_name, sizeof(out->card_name), "%s", caps.card_name);
    snprintf(out->usb_id, sizeof(out->usb_id), "%s", caps.usb_id);
    return 0;
}
