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
#include "xr_head_tracker.h"
#include "xr_spatializer_engine.h"

#include <ctype.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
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
#define XR_AUDIO_CAP_STAGE_FRAMES        1024u /* >= 960 (20ms @ 48kHz ALSA period) for single-call pcm_readi */
#define XR_AUDIO_CAP_DECIM_MAX_OUT       ((XR_AUDIO_CAP_STAGE_FRAMES / 2u) + 4u)
#define XR_AUDIO_CAP_WAIT_MS             60    /* 3x 20ms ALSA period (< 80ms speaker DMA buffer): steady bounded wait */
#define XR_AUDIO_CAP_START_WAIT_MS       80    /* 4x 20ms ALSA period (<= 80ms speaker DMA buffer): cold ADSP/FLL1 start */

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

static void xr_audio_sleep_us(uint32_t us) {
    if (us == 0u) return;
    struct timespec ts;
    ts.tv_sec = (time_t)(us / 1000000u);
    ts.tv_nsec = (long)((us % 1000000u) * 1000u);
    while (nanosleep(&ts, &ts) < 0 && errno == EINTR) {
    }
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

static const char *in_route_to_xml_path_for_dev(uint32_t route_id, uint32_t pcm_dev, bool in_call) {
    if (in_call && pcm_dev == 6u) {
        switch (route_id) {
        case DIJUN_AUDIO_ROUTE_HEADSET_MIC: return "record voice wired headset mic";
        case DIJUN_AUDIO_ROUTE_USB_MIC:     return "record voice usb headset mic";
        case DIJUN_AUDIO_ROUTE_BT_SCO_MIC:  return "record voice bluetooth sco headset in";
        case DIJUN_AUDIO_ROUTE_BACK_MIC:    return "record voice speaker mic";
        default:                            return "record voice handset mic";
        }
    }
    if (pcm_dev == 0u) {
        switch (route_id) {
        case DIJUN_AUDIO_ROUTE_BACK_MIC:    return "record ull speaker mic";
        case DIJUN_AUDIO_ROUTE_HEADSET_MIC: return "record ull wired headset mic";
        default:                            return "record ull handset mic";
        }
    }
    if (pcm_dev == 1u) {
        switch (route_id) {
        case DIJUN_AUDIO_ROUTE_BACK_MIC:    return "record fast speaker mic";
        case DIJUN_AUDIO_ROUTE_HEADSET_MIC: return "record fast wired headset mic";
        case DIJUN_AUDIO_ROUTE_USB_MIC:     return "record fast usb headset mic";
        case DIJUN_AUDIO_ROUTE_BT_SCO_MIC:  return "record fast bluetooth sco headset in";
        default:                            return "record fast handset mic";
        }
    }
    switch (route_id) {
    case DIJUN_AUDIO_ROUTE_BACK_MIC:    return "record primary speaker mic";
    case DIJUN_AUDIO_ROUTE_HEADSET_MIC: return "record primary wired headset mic";
    case DIJUN_AUDIO_ROUTE_USB_MIC:     return "record primary usb headset mic";
    case DIJUN_AUDIO_ROUTE_BT_SCO_MIC:  return "record primary bluetooth sco headset in";
    default:                            return "record primary handset mic";
    }
}

static const char *in_route_to_xml_path(uint32_t route_id, bool in_call) {
    return in_route_to_xml_path_for_dev(route_id, in_call ? 6u : 2u, in_call);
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
    /* Stock audio_route_config.xml defines <path name="speaker"> (no "speaker-voice" entry). */
    if (route_id == DIJUN_AUDIO_ROUTE_SPEAKER) {
        return "speaker";
    }
    switch (route_id) {
    case DIJUN_AUDIO_ROUTE_EARPIECE:      return "earpiece";
    case DIJUN_AUDIO_ROUTE_WIRED_HEADSET: return "wired headset";
    case DIJUN_AUDIO_ROUTE_WIRED_HEADPHN: return "wired headphone";
    case DIJUN_AUDIO_ROUTE_USB_HEADSET:   return "usb headset";
    case DIJUN_AUDIO_ROUTE_BT_SCO:        return "bluetooth sco out";
    default:                              return "speaker";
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

static bool xr_bndk_ensure_ready_ex(struct xr_audio_ctx *ctx, bool urgent) {
    struct xr_bndk_syms s;
    if (!xr_bndk_load_syms(ctx, &s)) {
        /* Library or core AIBinder symbols permanently absent on this runtime */
        __atomic_store_n(&ctx->bndk_lib_missing, true, __ATOMIC_RELEASE);
        return false;
    }
    if (ctx->bndk_module && ctx->bndk_telephony) {
        if (s.isAlive((AIBinder *)ctx->bndk_module) && s.isAlive((AIBinder *)ctx->bndk_telephony)) {
            if (ctx->cfg_tel_rx <= 0 || ctx->cfg_earpiece <= 0 || ctx->cfg_speaker <= 0) {
                (void)xr_bndk_discover_ports(ctx, &s);
            }
            return true;
        }
        xr_bndk_release(ctx);
        ctx->bndk_last_probe_fail_ms = 0ull;
    }
    uint64_t now_ms = br_mono_ms();
    uint64_t backoff_ms = urgent ? 0ull : 2000ull;
    if (backoff_ms > 0ull && ctx->bndk_last_probe_fail_ms != 0ull &&
        now_ms < ctx->bndk_last_probe_fail_ms + backoff_ms) {
        return false;
    }
    ctx->bndk_attempted = true;

    if (!ctx->bndk_cls_module) {
        ctx->bndk_cls_module = s.classDefine("android.hardware.audio.core.IModule",
                                             xr_bndk_on_create, xr_bndk_on_destroy, xr_bndk_on_tx);
    }
    if (!ctx->bndk_cls_telephony) {
        ctx->bndk_cls_telephony = s.classDefine("android.hardware.audio.core.ITelephony",
                                                xr_bndk_on_create, xr_bndk_on_destroy, xr_bndk_on_tx);
    }
    if (!ctx->bndk_cls_module || !ctx->bndk_cls_telephony) {
        ctx->bndk_last_probe_fail_ms = now_ms;
        return false;
    }

    AIBinder *mod = (AIBinder *)s.checkService("android.hardware.audio.core.IModule/default");
    if (!mod) {
        ctx->bndk_last_probe_fail_ms = now_ms;
        return false;
    }
    if (!s.associateClass(mod, (const AIBinder_Class *)ctx->bndk_cls_module)) {
        s.decStrong(mod);
        ctx->bndk_last_probe_fail_ms = now_ms;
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
        ctx->bndk_last_probe_fail_ms = now_ms;
        return false;
    }
    ctx->bndk_telephony = tel;
    ctx->bndk_last_probe_fail_ms = 0ull;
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

/* R3.5.7-H async telephony AIDL helpers & lock-free call ownership predicates */
#define XR_BNDK_DIRTY_MODE  (1u << 0)
#define XR_BNDK_DIRTY_ROUTE (1u << 1)
#define XR_BNDK_DIRTY_VOL   (1u << 2)
#define XR_BNDK_DIRTY_MUTE  (1u << 3)

static inline bool xr_audio_is_aidl_incall_owned(const struct xr_audio_ctx *ctx) {
    return __atomic_load_n(&ctx->aidl_incall_active, __ATOMIC_ACQUIRE) ||
           __atomic_load_n(&ctx->bndk_incall_pending, __ATOMIC_ACQUIRE);
}

static inline bool xr_audio_is_fk_incall(const struct xr_audio_ctx *ctx) {
    return __atomic_load_n(&ctx->fk_incall_active, __ATOMIC_ACQUIRE);
}

static inline bool xr_audio_bndk_should_use_async(const struct xr_audio_ctx *ctx) {
    const struct xr_bndk_ops *ops = __atomic_load_n(&ctx->bndk_ops, __ATOMIC_ACQUIRE);
    if (ops != NULL) return true;
    return (!ctx->mock_mode) && !__atomic_load_n(&ctx->bndk_lib_missing, __ATOMIC_ACQUIRE);
}

static bool xr_bndk_call_ensure_ready(struct xr_audio_ctx *ctx, bool urgent) {
    const struct xr_bndk_ops *ops = __atomic_load_n(&ctx->bndk_ops, __ATOMIC_ACQUIRE);
    if (ops) {
        return ops->ensure_ready ? ops->ensure_ready(ctx, ops->user_ctx) : true;
    }
    return xr_bndk_ensure_ready_ex(ctx, urgent);
}

static int xr_bndk_call_set_patch(struct xr_audio_ctx *ctx, uint32_t route_id) {
    const struct xr_bndk_ops *ops = __atomic_load_n(&ctx->bndk_ops, __ATOMIC_ACQUIRE);
    if (ops) {
        return ops->set_telephony_patch ? ops->set_telephony_patch(ctx, route_id, ops->user_ctx) : 0;
    }
    return xr_bndk_set_telephony_patch(ctx, route_id);
}

static int xr_bndk_call_reset_patch(struct xr_audio_ctx *ctx) {
    const struct xr_bndk_ops *ops = __atomic_load_n(&ctx->bndk_ops, __ATOMIC_ACQUIRE);
    if (ops) {
        return ops->reset_telephony_patch ? ops->reset_telephony_patch(ctx, ops->user_ctx) : 0;
    }
    return xr_bndk_reset_telephony_patch(ctx);
}

static int xr_bndk_call_switch_mode(struct xr_audio_ctx *ctx, int32_t mode) {
    const struct xr_bndk_ops *ops = __atomic_load_n(&ctx->bndk_ops, __ATOMIC_ACQUIRE);
    if (ops) {
        return ops->switch_audio_mode ? ops->switch_audio_mode(ctx, mode, ops->user_ctx) : 0;
    }
    return xr_bndk_switch_audio_mode(ctx, mode);
}

static int xr_bndk_call_set_voice_vol(struct xr_audio_ctx *ctx, float vol) {
    const struct xr_bndk_ops *ops = __atomic_load_n(&ctx->bndk_ops, __ATOMIC_ACQUIRE);
    if (ops) {
        return ops->set_voice_volume ? ops->set_voice_volume(ctx, vol, ops->user_ctx) : 0;
    }
    return xr_bndk_set_voice_volume(ctx, vol);
}

static int xr_bndk_call_set_mic_mute(struct xr_audio_ctx *ctx, bool muted) {
    const struct xr_bndk_ops *ops = __atomic_load_n(&ctx->bndk_ops, __ATOMIC_ACQUIRE);
    if (ops) {
        return ops->set_mic_mute ? ops->set_mic_mute(ctx, muted, ops->user_ctx) : 0;
    }
    return xr_bndk_set_mic_mute(ctx, muted);
}

static void xr_bndk_call_release(struct xr_audio_ctx *ctx) {
    const struct xr_bndk_ops *ops = __atomic_load_n(&ctx->bndk_ops, __ATOMIC_ACQUIRE);
    if (ops) {
        if (ops->release) ops->release(ctx, ops->user_ctx);
        return;
    }
    xr_bndk_release(ctx);
}

static bool xr_bndk_enqueue_locked(struct xr_audio_ctx *ctx, uint32_t dirty,
                                   uint32_t mode, uint32_t route_id,
                                   uint32_t voice_vol_q20, bool mic_muted);
static void xr_bndk_stop_and_join(struct xr_audio_ctx *ctx);

static int mixer_get_int(struct xr_audio_ctx *ctx, void *mixer, const char *name);
static void mixer_set_int_force(struct xr_audio_ctx *ctx, void *mixer, const char *name, int val);
static bool mixer_set_int_checked(struct xr_audio_ctx *ctx, void *mixer, const char *name, int val);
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
        __atomic_store_n(&ctx->cal_ambient_set, false, __ATOMIC_RELEASE);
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
    /* b000030 T3: Once cs_dsp.running is confirmed (calr_init > 0), inject nominal 25 degC
     * ambient temperature baseline for CS35L43 Protect Lite thermal model (matching OS4 libcrussp.so). */
    bool amb_b_ok = false;
    bool amb_t_ok = false;
    if (ctx->dsp_probe.calr_init_b > 0) {
        amb_b_ok = mixer_set_int_checked(ctx, mixer, "B DSP Set CAL_AMBIENT",
                                         XR_SPEAKER_CAL_AMBIENT_DEFAULT);
    }
    if (ctx->dsp_probe.calr_init_t > 0) {
        amb_t_ok = mixer_set_int_checked(ctx, mixer, "T DSP Set CAL_AMBIENT",
                                         XR_SPEAKER_CAL_AMBIENT_DEFAULT);
    }
    ctx->dsp_probe.cal_ambient_set = (amb_b_ok && amb_t_ok);
    __atomic_store_n(&ctx->cal_ambient_set, ctx->dsp_probe.cal_ambient_set, __ATOMIC_RELEASE);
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

static void *xr_card0_mixer_acquire(struct xr_audio_ctx *ctx) {
    if (!ctx || !ctx->fn_mixer_open || !ctx->fn_mixer_close) return NULL;
    pthread_mutex_lock(&ctx->card0_mixer_lock);
    if (ctx->card0_mixer != NULL && ctx->card0_mixer_opened_by != ctx->fn_mixer_open) {
        if (ctx->card0_mixer_closer) {
            ctx->card0_mixer_closer(ctx->card0_mixer);
        } else {
            ctx->fn_mixer_close(ctx->card0_mixer);
        }
        ctx->card0_mixer = NULL;
        ctx->card0_mixer_opened_by = NULL;
        ctx->card0_mixer_closer = NULL;
    }
    if (ctx->card0_mixer == NULL) {
        ctx->card0_mixer = ctx->fn_mixer_open(0u);
        if (ctx->card0_mixer != NULL) {
            ctx->card0_mixer_opened_by = ctx->fn_mixer_open;
            ctx->card0_mixer_closer = ctx->fn_mixer_close;
            ctx->stat_card0_mixer_opens++;
        }
    }
    if (ctx->card0_mixer == NULL) {
        pthread_mutex_unlock(&ctx->card0_mixer_lock);
        return NULL;
    }
    return ctx->card0_mixer;
}

static void xr_card0_mixer_release(struct xr_audio_ctx *ctx) {
    if (!ctx) return;
    pthread_mutex_unlock(&ctx->card0_mixer_lock);
}

static void xr_card0_mixer_close_cached(struct xr_audio_ctx *ctx) {
    if (!ctx) return;
    pthread_mutex_lock(&ctx->card0_mixer_lock);
    if (ctx->card0_mixer != NULL) {
        if (ctx->card0_mixer_closer) {
            ctx->card0_mixer_closer(ctx->card0_mixer);
        } else if (ctx->fn_mixer_close) {
            ctx->fn_mixer_close(ctx->card0_mixer);
        }
        ctx->card0_mixer = NULL;
        ctx->card0_mixer_opened_by = NULL;
        ctx->card0_mixer_closer = NULL;
    }
    pthread_mutex_unlock(&ctx->card0_mixer_lock);
}

static void refresh_smartpa_status(struct xr_audio_ctx *ctx) {
    if (!ctx || ctx->mock_mode) return;
    if (!ctx->fn_mixer_open || !ctx->fn_mixer_close || !ctx->fn_mixer_get_ctl_by_name) {
        ctx->dsp_hw_verified = false;
        ctx->smartpa_protected = false;
        snprintf(ctx->smartpa_mode_reason, sizeof(ctx->smartpa_mode_reason), "FAIL_NO_TINYALSA");
        return;
    }
    void *mixer = xr_card0_mixer_acquire(ctx);
    if (!mixer) {
        ctx->dsp_hw_verified = false;
        ctx->smartpa_protected = false;
        snprintf(ctx->smartpa_mode_reason, sizeof(ctx->smartpa_mode_reason), "FAIL_MIXER_OPEN");
        return;
    }
    (void)probe_and_verify_cs35l43_halo_dsp(ctx, mixer, false);
    xr_card0_mixer_release(ctx);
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

static bool mixer_set_int_checked(struct xr_audio_ctx *ctx, void *mixer,
                                  const char *name, int val) {
    if (!ctx || !mixer || !name || !ctx->fn_mixer_get_ctl_by_name || !ctx->fn_mixer_ctl_set_value) {
        return false;
    }
    void *ctl = ctx->fn_mixer_get_ctl_by_name(mixer, name);
    if (!ctl) return false;
    return (ctx->fn_mixer_ctl_set_value(ctl, 0u, val) == 0);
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

static void mixer_set_int_if_diff(struct xr_audio_ctx *ctx, void *mixer,
                                  const char *name, int val) {
    void *ctl = ctx->fn_mixer_get_ctl_by_name(mixer, name);
    if (!ctl || !ctx->fn_mixer_ctl_set_value) return;
    if (ctx->fn_mixer_ctl_get_value && ctx->fn_mixer_ctl_get_value(ctl, 0u) == val) {
        return;
    }
    (void)ctx->fn_mixer_ctl_set_value(ctl, 0u, val);
}

static void mixer_set_enum_if_diff(struct xr_audio_ctx *ctx, void *mixer,
                                   const char *name, const char *enum_str) {
    if (!ctx->fn_mixer_ctl_set_enum_by_string || !enum_str) return;
    void *ctl = ctx->fn_mixer_get_ctl_by_name(mixer, name);
    if (!ctl) return;
    if (ctx->fn_mixer_ctl_get_value && ctx->fn_mixer_ctl_get_enum_string) {
        int cur = ctx->fn_mixer_ctl_get_value(ctl, 0u);
        if (cur >= 0) {
            const char *cur_s = ctx->fn_mixer_ctl_get_enum_string(ctl, (unsigned int)cur);
            if (cur_s && strcmp(cur_s, enum_str) == 0) {
                return;
            }
        }
    }
    (void)ctx->fn_mixer_ctl_set_enum_by_string(ctl, enum_str);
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

static inline bool xr_audio_has_card0_mixer(const struct xr_audio_ctx *ctx) {
    return ctx != NULL && !ctx->mock_mode &&
           ctx->fn_mixer_open != NULL && ctx->fn_mixer_close != NULL &&
           ctx->fn_mixer_get_ctl_by_name != NULL;
}

static void xr_audio_premute_speaker_amp_locked(struct xr_audio_ctx *ctx) {
    if (!ctx || !xr_audio_has_card0_mixer(ctx)) return;
    void *mixer = xr_card0_mixer_acquire(ctx);
    if (!mixer) return;
    mixer_set_int_force(ctx, mixer, "B Amp Gain", 0);
    mixer_set_int_force(ctx, mixer, "T Amp Gain", 0);
    mixer_set_int_force(ctx, mixer, "B Digital PCM Volume", 0);
    mixer_set_int_force(ctx, mixer, "T Digital PCM Volume", 0);
    xr_card0_mixer_release(ctx);
}

static void sync_alsa_out_controls(struct xr_audio_ctx *ctx, uint32_t route_id) {
    if (!ctx) return;
    load_persist_smartpa_calr_once(ctx);
    xr_audio_compute_speaker_hw_gains(ctx);

    if (!xr_audio_has_card0_mixer(ctx)) {
        return;
    }
    if (route_id != DIJUN_AUDIO_ROUTE_SPEAKER &&
        route_id != DIJUN_AUDIO_ROUTE_EARPIECE &&
        route_id != DIJUN_AUDIO_ROUTE_DP_AUX &&
        route_id != DIJUN_AUDIO_ROUTE_USB_HEADSET) {
        return;
    }
    void *mixer = xr_card0_mixer_acquire(ctx);
    if (!mixer) return;
    if (route_id == DIJUN_AUDIO_ROUTE_USB_HEADSET) {
        ctx->spk_amp_soft_pending = false;
        ctx->spk_amp_soft_armed_ms = 0ull;
        mixer_set_int_force(ctx, mixer, "B AMP Enable Switch", 0);
        mixer_set_int_force(ctx, mixer, "T AMP Enable Switch", 0);
        bridge_diag_logf("alsa_out route=usb_headset b_en=0 t_en=0");
        xr_card0_mixer_release(ctx);
        return;
    }
    if (route_id == DIJUN_AUDIO_ROUTE_DP_AUX) {
        ctx->spk_amp_soft_pending = false;
        ctx->spk_amp_soft_armed_ms = 0ull;
        mixer_set_int_force(ctx, mixer, "B AMP Enable Switch", 0);
        mixer_set_int_force(ctx, mixer, "T AMP Enable Switch", 0);
        mixer_set_int_force(ctx, mixer, "T Enable RCV Pin Control", 1);
        bridge_diag_logf("alsa_out route=dp_aux b_en=0 t_en=0 rcv_pin=1");
        xr_card0_mixer_release(ctx);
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
        if (ctx->spk_amp_soft_pending) {
            /* R8-r5 Fix 3: Enable CS35L43 at muted digital volume & 0 amp gain first; caller
             * ramps back to eb_vol/eb_gain after the first period of zero frames completes. */
            mixer_set_int_force(ctx, mixer, "B Amp Gain", 0);
            mixer_set_int_force(ctx, mixer, "T Amp Gain", 0);
            mixer_set_int_force(ctx, mixer, "B Digital PCM Volume", 0);
            mixer_set_int_force(ctx, mixer, "T Digital PCM Volume", 0);
            mixer_set_int_force(ctx, mixer, "T Enable RCV Pin Control", 1);
            mixer_set_int_force(ctx, mixer, "B AMP Enable Switch", 1);
            mixer_set_int_force(ctx, mixer, "T AMP Enable Switch", 1);
            ctx->spk_amp_soft_armed_ms = br_mono_ms();
        } else {
            mixer_set_int_force(ctx, mixer, "B Amp Gain", (int)eb_gain);
            mixer_set_int_force(ctx, mixer, "T Amp Gain", (int)et_gain);
            mixer_set_int_force(ctx, mixer, "B Digital PCM Volume", (int)eb_vol);
            mixer_set_int_force(ctx, mixer, "T Digital PCM Volume", (int)et_vol);
            mixer_set_int_force(ctx, mixer, "T Enable RCV Pin Control", 1);
            mixer_set_int_force(ctx, mixer, "B AMP Enable Switch", 1);
            mixer_set_int_force(ctx, mixer, "T AMP Enable Switch", 1);
        }

        if (!ctx->out_ctl_logged || (dsp_ok && !was_verified)) {
            ctx->out_ctl_logged = true;
            bridge_diag_logf(
                "alsa_out route=speaker dsp_hw_verified=%d smartpa=%d pre_pmu_armed=%d reason=%s mode_b=%d mode_t=%d pcm_dsp=%d/%d calr_live=%d/%d calr_init=%d/%d cal_ambient_set=%d calr_ok=%d calr_src=%s pretrim_bt_x1000=%u/%u b_vol=%d t_vol=%d b_gain=%d t_gain=%d",
                (int)ctx->dsp_hw_verified, (int)ctx->smartpa_protected,
                (int)dsp_armed_pre_pmu,
                ctx->smartpa_mode_reason[0] ? ctx->smartpa_mode_reason : "UNINIT",
                ctx->dsp_probe.dsp_mode_b, ctx->dsp_probe.dsp_mode_t,
                (int)ctx->dsp_probe.pcm_src_dsp_b, (int)ctx->dsp_probe.pcm_src_dsp_t,
                ctx->dsp_probe.live_calr_b, ctx->dsp_probe.live_calr_t,
                ctx->dsp_probe.calr_init_b, ctx->dsp_probe.calr_init_t,
                __atomic_load_n(&ctx->cal_ambient_set, __ATOMIC_ACQUIRE) ? 1 : 0,
                (int)calr_ok,
                ctx->calr_source_path[0] ? ctx->calr_source_path : "none",
                (unsigned)(DIJUN_SPK_BOT_PRETRIM_GAIN * 1000.0f + 0.5f),
                (unsigned)(DIJUN_SPK_TOP_PRETRIM_GAIN * 1000.0f + 0.5f),
                mixer_get_int(ctx, mixer, "B Digital PCM Volume"),
                mixer_get_int(ctx, mixer, "T Digital PCM Volume"),
                mixer_get_int(ctx, mixer, "B Amp Gain"),
                mixer_get_int(ctx, mixer, "T Amp Gain"));
        }
        xr_audio_write_runtime_state(ctx);
    } else {
        ctx->spk_amp_soft_pending = false;
        ctx->spk_amp_soft_armed_ms = 0ull;
        mixer_set_int_force(ctx, mixer, "T Enable RCV Pin Control", 0);
        mixer_set_enum(ctx, mixer, "T PCM Source", "ASPRX1");
        mixer_set_int_force(ctx, mixer, "T Amp Gain", 13);
        mixer_clamp_int_safe(ctx, mixer, "T Digital PCM Volume", 1, 409, 409);
        mixer_set_int_force(ctx, mixer, "T AMP Enable Switch", 1);
        mixer_set_int_force(ctx, mixer, "B AMP Enable Switch", 0);
    }
    xr_card0_mixer_release(ctx);
}

static void xr_audio_ramp_speaker_amp_locked(struct xr_audio_ctx *ctx) {
    if (!ctx) return;
    ctx->spk_amp_soft_pending = false;
    uint64_t armed_ms = ctx->spk_amp_soft_armed_ms;
    ctx->spk_amp_soft_armed_ms = 0ull;
    if (!xr_audio_has_card0_mixer(ctx)) return;
    /* R8-r7: Allow CS35L43 DAPM/charge-pump and zero pre-roll DMA to settle before stepping
     * gain up from 0/0, without blocking indefinitely on shutdown abort or route-switch waiters. */
    if (armed_ms > 0ull && !__atomic_load_n(&ctx->render_io_abort_all, __ATOMIC_ACQUIRE)) {
        uint32_t target_settle = (__atomic_load_n(&ctx->route_switch_waiters, __ATOMIC_ACQUIRE) > 0u)
                                     ? 5u
                                     : XR_AUDIO_SPK_SOFT_SETTLE_MS;
        uint64_t now_ms = br_mono_ms();
        if (now_ms >= armed_ms && (now_ms - armed_ms) < (uint64_t)target_settle) {
            uint32_t rem_ms = target_settle - (uint32_t)(now_ms - armed_ms);
            for (uint32_t w = 0u; w < rem_ms; w++) {
                if (__atomic_load_n(&ctx->render_io_abort_all, __ATOMIC_ACQUIRE)) break;
                xr_audio_sleep_us(1000u);
            }
        }
    }
    if (ctx->initialized) pthread_mutex_lock(&ctx->profile_lock);
    uint32_t eb_gain = ctx->eff_b_amp_gain;
    uint32_t et_gain = ctx->eff_t_amp_gain;
    uint32_t eb_vol  = ctx->eff_b_dig_vol;
    uint32_t et_vol  = ctx->eff_t_dig_vol;
    if (ctx->initialized) pthread_mutex_unlock(&ctx->profile_lock);
    void *mixer = xr_card0_mixer_acquire(ctx);
    if (!mixer) return;
    uint32_t prev_gb = 0u, prev_gt = 0u, prev_vb = 0u, prev_vt = 0u;
    const uint32_t steps = XR_AUDIO_SPK_SOFT_RAMP_STEPS;
    for (uint32_t step = 1u; step <= steps; step++) {
        uint32_t gb = (eb_gain * step) / steps;
        uint32_t gt = (et_gain * step) / steps;
        uint32_t vb = (eb_vol * step) / steps;
        uint32_t vt = (et_vol * step) / steps;
        if (gb != prev_gb || step == steps) {
            mixer_set_int_force(ctx, mixer, "B Amp Gain", (int)gb);
            prev_gb = gb;
        }
        if (gt != prev_gt || step == steps) {
            mixer_set_int_force(ctx, mixer, "T Amp Gain", (int)gt);
            prev_gt = gt;
        }
        if (vb != prev_vb || step == steps) {
            mixer_set_int_force(ctx, mixer, "B Digital PCM Volume", (int)vb);
            prev_vb = vb;
        }
        if (vt != prev_vt || step == steps) {
            mixer_set_int_force(ctx, mixer, "T Digital PCM Volume", (int)vt);
            prev_vt = vt;
        }
        if (step < steps && !__atomic_load_n(&ctx->render_io_abort_all, __ATOMIC_ACQUIRE)) {
            uint32_t step_us = (__atomic_load_n(&ctx->route_switch_waiters, __ATOMIC_ACQUIRE) > 0u)
                                   ? 500u
                                   : 1500u;
            xr_audio_sleep_us(step_us);
        }
    }
    xr_card0_mixer_release(ctx);
    bridge_diag_logf("alsa_out spk_soft_ramp_done steps=%u b_vol=%u t_vol=%u b_gain=%u t_gain=%u",
                     steps, eb_vol, et_vol, eb_gain, et_gain);
}

static uint32_t xr_audio_active_cap_dev(const struct xr_audio_ctx *ctx) {
    if (!ctx) return 2u;
    if (ctx->shared_cap_pcm != NULL && ctx->shared_cap_refs > 0u) {
        return ctx->shared_cap_dev;
    }
    for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
        const struct xr_audio_stream *s = &ctx->streams[i];
        if (s->in_use && s->is_capture && !s->is_incall_rec && s->usb_adc_card_idx < 1) {
            return s->pcm_device_id;
        }
    }
    return 2u;
}

static void sync_alsa_in_controls_for_dev(struct xr_audio_ctx *ctx, uint32_t route_id, uint32_t pcm_dev) {
    if (!ctx || ctx->mock_mode || !ctx->fn_mixer_open || !ctx->fn_mixer_close ||
        !ctx->fn_mixer_get_ctl_by_name) {
        return;
    }
    if (route_id != DIJUN_AUDIO_ROUTE_BUILTIN_MIC &&
        route_id != DIJUN_AUDIO_ROUTE_BACK_MIC &&
        route_id != DIJUN_AUDIO_ROUTE_HEADSET_MIC) {
        return;
    }
    if (ctx->in_ctl_synced && !ctx->in_ctl_force_resync &&
        ctx->in_ctl_route == route_id && ctx->in_ctl_dev == pcm_dev) {
        ctx->stat_in_ctl_skips++;
        return;
    }
    void *mixer = xr_card0_mixer_acquire(ctx);
    if (!mixer) return;
    bool use_force = ctx->in_ctl_force_resync || (ctx->fn_mixer_ctl_get_enum_string == NULL);
    if (pcm_dev <= 2u && !xr_audio_is_aidl_incall_owned(ctx) &&
        __atomic_load_n(&ctx->call_mode, __ATOMIC_ACQUIRE) != DIJUN_AUDIO_MODE_IN_CALL) {
        char mx_ctl[64];
        snprintf(mx_ctl, sizeof(mx_ctl), "XR_media%u Mixer XR_TDM9_TX", pcm_dev);
        if (use_force) mixer_set_int_force(ctx, mixer, mx_ctl, 1);
        else mixer_set_int_if_diff(ctx, mixer, mx_ctl, 1);
    }
    /* Force-reinforce shared Codec FLL1/Clock controls on cold boot, fallback, or
     * playback route resets; otherwise read-before-write diff eliminates slow I2C writes. */
    if (use_force) {
        mixer_set_int_force(ctx, mixer, "Codec Clock", 1);
        mixer_set_enum(ctx, mixer, "Codec Fll1 Clock", "FLL1");
        mixer_set_enum(ctx, mixer, "DMIC Supply Mux", "OFF");
        mixer_set_enum(ctx, mixer, "IN1 Mode", "Analog");
        mixer_set_enum(ctx, mixer, "IN2 Mode", "Analog");
        mixer_set_enum(ctx, mixer, "IN3 Mode", "Analog");
    } else {
        mixer_set_int_if_diff(ctx, mixer, "Codec Clock", 1);
        mixer_set_enum_if_diff(ctx, mixer, "Codec Fll1 Clock", "FLL1");
        mixer_set_enum_if_diff(ctx, mixer, "DMIC Supply Mux", "OFF");
        mixer_set_enum_if_diff(ctx, mixer, "IN1 Mode", "Analog");
        mixer_set_enum_if_diff(ctx, mixer, "IN2 Mode", "Analog");
        mixer_set_enum_if_diff(ctx, mixer, "IN3 Mode", "Analog");
    }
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
    xr_card0_mixer_release(ctx);
    ctx->in_ctl_synced = true;
    ctx->in_ctl_force_resync = false;
    ctx->in_ctl_route = route_id;
    ctx->in_ctl_dev = pcm_dev;
}

static void sync_alsa_in_controls(struct xr_audio_ctx *ctx, uint32_t route_id) {
    sync_alsa_in_controls_for_dev(ctx, route_id, xr_audio_active_cap_dev(ctx));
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
    ctx->in_ctl_synced = false;
    ctx->in_ctl_force_resync = true;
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
            if (ctx->spk_amp_soft_pending && strcmp(dev_path, "speaker") == 0) {
                /* R8-r7: Zero CS35L43 gain & digital PCM volume BEFORE audio_route XML sets
                 * B/T AMP Enable Switch=1 so the amp never powers up at prior 18 dB / 409. */
                xr_audio_premute_speaker_amp_locked(ctx);
            }
            (void)ctx->fn_ar_apply_and_update(ctx->ar_handle, dev_path);
            snprintf(ctx->active_dev_out, sizeof(ctx->active_dev_out), "%s", dev_path);
            for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
                const struct xr_audio_stream *os = &ctx->streams[i];
                if (!os->in_use || os->is_capture || os->bit_perfect_active || os->usb_dac_card_idx >= 1) continue;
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

static void apply_xml_route_out_all_active_ex(struct xr_audio_ctx *ctx, uint32_t route_id,
                                              bool fallback_fe1) {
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
            if (ctx->spk_amp_soft_pending && strcmp(dev_path, "speaker") == 0) {
                /* R8-r7: Zero CS35L43 gain & digital PCM volume BEFORE audio_route XML sets
                 * B/T AMP Enable Switch=1 so the amp never powers up at prior 18 dB / 409. */
                xr_audio_premute_speaker_amp_locked(ctx);
            }
            (void)ctx->fn_ar_apply_and_update(ctx->ar_handle, dev_path);
            snprintf(ctx->active_dev_out, sizeof(ctx->active_dev_out), "%s", dev_path);
        }
        size_t applied_cnt = 0u;
        for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
            const struct xr_audio_stream *s = &ctx->streams[i];
            if (!s->in_use || s->is_capture || s->bit_perfect_active || s->usb_dac_card_idx >= 1) continue;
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
        if (applied_cnt == 0u && fallback_fe1) {
            const char *prim_uc = out_route_to_xml_path_for_dev(route_id, 1u, false);
            if (prim_uc) {
                apply_fe_only_xml_route_out(ctx, 1u, prim_uc);
            }
        }
    }
    sync_alsa_out_controls(ctx, route_id);
}

static void apply_xml_route_out_all_active(struct xr_audio_ctx *ctx, uint32_t route_id) {
    apply_xml_route_out_all_active_ex(ctx, route_id, true);
}

static void apply_xml_route_in_for_dev(struct xr_audio_ctx *ctx, uint32_t pcm_dev,
                                       const char *uc_path, const char *dev_path) {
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
            ctx->in_ctl_synced = false;
        }
        if (uc_path && strcmp(ctx->active_path_in, uc_path) != 0) {
            int arc = ctx->fn_ar_apply_and_update(ctx->ar_handle, uc_path);
            if (arc != 0 && strcmp(uc_path, "record camcorder") == 0) {
                uc_path = "record primary speaker mic";
                (void)ctx->fn_ar_apply_and_update(ctx->ar_handle, uc_path);
            } else if (arc != 0 && strncmp(uc_path, "record voice ", 13) == 0) {
                uc_path = in_route_to_xml_path_for_dev(ctx->active_in_route, pcm_dev, false);
                (void)ctx->fn_ar_apply_and_update(ctx->ar_handle, uc_path);
            } else if (arc != 0 && strncmp(uc_path, "record fast ", 12) == 0) {
                uc_path = in_route_to_xml_path_for_dev(ctx->active_in_route, 2u, false);
                (void)ctx->fn_ar_apply_and_update(ctx->ar_handle, uc_path);
            }
            snprintf(ctx->active_path_in, sizeof(ctx->active_path_in), "%s", uc_path);
            ctx->in_ctl_synced = false;
        }
    }
    sync_alsa_in_controls_for_dev(ctx, ctx->active_in_route, pcm_dev);
}

static inline bool xr_stream_uses_usb_out(const struct xr_audio_stream *s) {
    return s != NULL && (s->bit_perfect_active || s->usb_dac_card_idx >= 1 || s->usb_dac_fd >= 0);
}

static inline bool xr_audio_is_dsd_stream(const struct xr_audio_stream *s);

static bool xr_has_other_usb_out_stream(const struct xr_audio_ctx *ctx,
                                        const struct xr_audio_stream *exclude) {
    if (!ctx) return false;
    for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
        const struct xr_audio_stream *s = &ctx->streams[i];
        if (s->in_use && s != exclude && !s->is_capture && xr_stream_uses_usb_out(s)) {
            return true;
        }
    }
    return false;
}

static bool xr_has_other_usb_out_stream_on_card(const struct xr_audio_ctx *ctx,
                                                int32_t card_idx,
                                                const struct xr_audio_stream *exclude) {
    if (!ctx || card_idx < 1) return false;
    for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
        const struct xr_audio_stream *s = &ctx->streams[i];
        if (s->in_use && s != exclude && !s->is_capture &&
            xr_stream_uses_usb_out(s) && s->usb_dac_card_idx == card_idx) {
            return true;
        }
    }
    return false;
}

static bool xr_has_other_card0_speaker_stream(const struct xr_audio_ctx *ctx,
                                              const struct xr_audio_stream *exclude) {
    if (!ctx) return false;
    for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
        const struct xr_audio_stream *s = &ctx->streams[i];
        if (s->in_use && s != exclude && !s->is_capture && !s->is_incall_rec &&
            !xr_stream_uses_usb_out(s) && !s->dp_bit_exact_active) {
            return true;
        }
    }
    return false;
}

static void xr_save_spk_amp_enable_locked(struct xr_audio_ctx *ctx,
                                          int *out_b, int *out_t, bool *out_saved) {
    *out_b = -1;
    *out_t = -1;
    *out_saved = false;
    if (!xr_audio_has_card0_mixer(ctx)) return;
    void *mx = xr_card0_mixer_acquire(ctx);
    if (!mx) return;
    *out_b = mixer_get_int(ctx, mx, "B AMP Enable Switch");
    *out_t = mixer_get_int(ctx, mx, "T AMP Enable Switch");
    xr_card0_mixer_release(ctx);
    *out_saved = (*out_b >= 0 || *out_t >= 0);
}

static void xr_restore_spk_amp_enable_locked(struct xr_audio_ctx *ctx,
                                             int saved_b, int saved_t, bool saved) {
    if (!saved || !xr_audio_has_card0_mixer(ctx)) return;
    void *mx = xr_card0_mixer_acquire(ctx);
    if (!mx) return;
    if (saved_b >= 0) mixer_set_int_force(ctx, mx, "B AMP Enable Switch", saved_b);
    if (saved_t >= 0) mixer_set_int_force(ctx, mx, "T AMP Enable Switch", saved_t);
    xr_card0_mixer_release(ctx);
}

static bool xr_has_active_speaker_pcm_stream_locked(const struct xr_audio_ctx *ctx) {
    if (!ctx) return false;
    for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
        const struct xr_audio_stream *ps = &ctx->streams[i];
        if (!ps->in_use || ps->is_capture) continue;
        if (!__atomic_load_n(&ps->running, __ATOMIC_ACQUIRE) || ps->paused) continue;
        if (xr_stream_uses_usb_out(ps) || xr_audio_is_dsd_stream(ps) || ps->dp_bit_exact_active) continue;
        if (!ctx->mock_mode && !ps->tinyalsa_pcm) continue;
        return true;
    }
    return false;
}

static void xr_audio_maybe_flush_spk_amp_soft_locked(struct xr_audio_ctx *ctx) {
    if (!ctx || !ctx->spk_amp_soft_pending) return;
    if (__atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE) != DIJUN_AUDIO_ROUTE_SPEAKER) {
        ctx->spk_amp_soft_pending = false;
        ctx->spk_amp_soft_armed_ms = 0ull;
        return;
    }
    if (!xr_has_active_speaker_pcm_stream_locked(ctx)) {
        xr_audio_ramp_speaker_amp_locked(ctx);
    }
}

static void xr_clear_active_dac_plan_if_idle(struct xr_audio_ctx *ctx,
                                             const struct xr_audio_stream *exclude) {
    if (!ctx || xr_has_other_usb_out_stream(ctx, exclude)) return;
    pthread_mutex_lock(&ctx->profile_lock);
    memset(&ctx->active_dac_plan, 0, sizeof(ctx->active_dac_plan));
    ctx->active_dac_plan.card_idx = -1;
    pthread_mutex_unlock(&ctx->profile_lock);
}

static bool has_stream_dir(const struct xr_audio_ctx *ctx, bool is_capture, bool only_running) {
    for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
        const struct xr_audio_stream *s = &ctx->streams[i];
        if (!s->in_use || s->is_capture != is_capture || s->is_incall_rec) continue;
        if (!is_capture && xr_stream_uses_usb_out(s)) continue;
        if (!only_running || __atomic_load_n(&s->running, __ATOMIC_ACQUIRE)) return true;
    }
    return false;
}

static bool xr_audio_playback_fe_in_use(const struct xr_audio_ctx *ctx, uint32_t pcm_dev,
                                        const struct xr_audio_stream *exclude, bool only_running) {
    for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
        const struct xr_audio_stream *s = &ctx->streams[i];
        if (!s->in_use || s->is_capture) continue;
        /* R8-r6 P1-07: Reserve card0 FE still pinned by an inflight/deferred-close render handle
         * (even for exclude or a stream already migrated to USB) until fn_pcm_close completes. */
        if (!only_running && s->render_inflight && s->render_io_is_card0 &&
            s->render_io_card0_dev == pcm_dev) {
            return true;
        }
        if (s == exclude || xr_stream_uses_usb_out(s)) continue;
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
        void *mx = xr_card0_mixer_acquire(ctx);
        if (mx) {
            mixer_set_int_force(ctx, mx, "XR_incall Mixer XR_TDM9_TX", 1);
            if (ctx->active_out_route == DIJUN_AUDIO_ROUTE_BT_SCO ||
                ctx->active_out_route == DIJUN_AUDIO_ROUTE_USB_HEADSET ||
                ctx->active_in_route == DIJUN_AUDIO_ROUTE_BT_SCO_MIC ||
                ctx->active_in_route == DIJUN_AUDIO_ROUTE_USB_MIC) {
                mixer_set_int_force(ctx, mx, "XR_incall Mixer XR_I2S4_TX", 1);
            }
            xr_card0_mixer_release(ctx);
        }
    }
    bridge_diag_logf("incall_rec_route applied out_route=%u in_route=%u call_mode=%u aidl=%d fk=%d silent=1",
                     ctx->active_out_route, ctx->active_in_route,
                     __atomic_load_n(&ctx->call_mode, __ATOMIC_ACQUIRE),
                     (int)xr_audio_is_aidl_incall_owned(ctx), (int)xr_audio_is_fk_incall(ctx));
}

static void reset_incall_rec_route(struct xr_audio_ctx *ctx) {
    if (!ctx || !ctx->active_incall_rec_path) return;
    if (!xr_audio_is_fk_incall(ctx) || xr_audio_is_aidl_incall_owned(ctx)) {
        if (ctx->ar_handle && ctx->fn_ar_reset_and_update) {
            (void)ctx->fn_ar_reset_and_update(ctx->ar_handle, "record incall voice in");
        }
        if (!ctx->mock_mode && ctx->fn_mixer_open && ctx->fn_mixer_close && ctx->fn_mixer_get_ctl_by_name) {
            void *mx = xr_card0_mixer_acquire(ctx);
            if (mx) {
                mixer_set_int_force(ctx, mx, "XR_incall Mixer XR_I2S4_TX", 0);
                mixer_set_int_force(ctx, mx, "XR_incall Mixer XR_TDM9_TX", 0);
                xr_card0_mixer_release(ctx);
            }
        }
        ctx->active_incall_rec_path = false;
        bridge_diag_logf("incall_rec_route reset call_mode=%u aidl=%d",
                         __atomic_load_n(&ctx->call_mode, __ATOMIC_ACQUIRE),
                         (int)xr_audio_is_aidl_incall_owned(ctx));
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
    if (!ctx) return;
    ctx->in_ctl_synced = false;
    if (!ctx->ar_handle || !ctx->fn_ar_reset_and_update) return;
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
    const char *kctl_name = "XR_MI2S0_RX";
    if (ctx->fn_mixer_open && ctx->fn_mixer_close && ctx->fn_mixer_get_ctl_by_name) {
        void *mixer = xr_card0_mixer_acquire(ctx);
        if (mixer) {
            void *ctl = ctx->fn_mixer_get_ctl_by_name(mixer, "XR_MI2S0_RX");
            if (!ctl) {
                ctl = ctx->fn_mixer_get_ctl_by_name(mixer, "FK_XR_MI2S0_RX");
                if (ctl) kctl_name = "FK_XR_MI2S0_RX";
            }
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
            xr_card0_mixer_release(ctx);
        } else {
            rc = -ENODEV;
        }
    }

    pthread_mutex_lock(&ctx->profile_lock);
    for (size_t i = 0u; i < 4u; ++i) ctx->last_dp_mi2s0_cfg[i] = vals[i];
    ctx->dp_mi2s0_cfg_count++;
    pthread_mutex_unlock(&ctx->profile_lock);

    bridge_diag_logf("dp_mi2s0_be cfg=%u/%u/%u -> %s=[%ld,%ld,%ld,%ld] rc=%d",
                     rate_hz, bit_width, channels, kctl_name, vals[0], vals[1], vals[2], vals[3], rc);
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

static bool xr_str_icontains(const char *hay, const char *needle) {
    if (!hay || !needle || !needle[0]) return false;
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p; p++) {
        size_t i = 0u;
        while (i < nlen && p[i] != '\0' &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) return true;
    }
    return false;
}

static bool xr_str_has_token_ci(const char *hay, const char *tok) {
    if (!hay || !tok || !tok[0]) return false;
    size_t tlen = strlen(tok);
    for (const char *p = hay; *p; p++) {
        if (p > hay && isalnum((unsigned char)p[-1])) continue;
        size_t i = 0u;
        while (i < tlen && p[i] != '\0' &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)tok[i])) {
            i++;
        }
        if (i == tlen && !isalnum((unsigned char)p[tlen])) return true;
    }
    return false;
}

/* ---- R4-A2 (R4-10 Fix 5): Versioned atomic Q5 preserve-/data audio config migration ----
 * One-shot idempotent upgrade (audio_seed_version=2) of legacy /data/vendor/dijun/
 * audio_profile.conf and audio_effects.conf without touching bsp/dijun-control-app/:
 *   - Upgrades legacy usb_dac_bit_perfect=0 / usb_dac_bitperfect=0 -> 1
 *   - Upgrades legacy headset_mute_ramp_ms=<N> (N < 30, e.g. 15) -> 30 (preserves >= 30)
 *   - Persists audio_seed_version=2 in BOTH audio_profile.conf AND sibling audio_seed.version
 *     so subsequent user manual edits (even if dijun_ctrl_agent rewrites audio_profile.conf
 *     without audio_seed_version) are strictly respected with ZERO re-writes.
 *   - Strictly Fail-Closed on symlinks, non-regular targets, and oversized (>=4096 B) files,
 *     with zero fchmod/fchmodat symbols. */
#define XR_AUDIO_MIG_MAX_BYTES 4096u

static const char *xr_mig_skip_bom(const char *s) {
    if (!s) return "";
    const unsigned char *u = (const unsigned char *)s;
    if (u[0] == 0xEFu && u[1] == 0xBBu && u[2] == 0xBFu) return s + 3;
    return s;
}

static int xr_mig_parse_active_kv(const char *line, const char *line_end,
                                  const char **k_out, size_t *kl_out,
                                  const char **v_out, size_t *vl_out) {
    const char *p = line;
    while (p < line_end && (*p == ' ' || *p == '\t')) p++;
    if (p >= line_end || *p == '#') return 0;
    const char *eq = p;
    while (eq < line_end && *eq != '=') eq++;
    if (eq >= line_end) return 0;
    const char *ke = eq;
    while (ke > p && (ke[-1] == ' ' || ke[-1] == '\t')) ke--;
    if (ke <= p) return 0;
    const char *v = eq + 1;
    while (v < line_end && (*v == ' ' || *v == '\t')) v++;
    const char *ve = v;
    while (ve < line_end && *ve != '#') ve++;
    while (ve > v && (ve[-1] == ' ' || ve[-1] == '\t')) ve--;
    *k_out = p;
    *kl_out = (size_t)(ke - p);
    *v_out = v;
    *vl_out = (size_t)(ve - v);
    return 2;
}

static bool xr_mig_parse_u32(const char *s, size_t len, uint32_t *out) {
    if (!s || len == 0u || !out) return false;
    uint64_t val = 0ull;
    for (size_t i = 0u; i < len; i++) {
        if (s[i] < '0' || s[i] > '9') return false;
        val = val * 10ull + (uint64_t)(s[i] - '0');
        if (val > 0xFFFFFFFFull) return false;
    }
    *out = (uint32_t)val;
    return true;
}

static bool xr_mig_get_seed_version(const char *buf, uint32_t *ver_out) {
    if (!buf || !ver_out) return false;
    const char *s = xr_mig_skip_bom(buf);
    bool found = false;
    uint32_t ver = 0u;
    while (*s) {
        const char *eol = s;
        while (*eol && *eol != '\n' && *eol != '\r') eol++;
        const char *k = NULL, *v = NULL;
        size_t kl = 0u, vl = 0u;
        if (xr_mig_parse_active_kv(s, eol, &k, &kl, &v, &vl) == 2 &&
            kl == 18u && memcmp(k, "audio_seed_version", 18u) == 0) {
            uint32_t parsed = 0u;
            if (xr_mig_parse_u32(v, vl, &parsed)) {
                ver = parsed;
                found = true;
            }
        }
        s = eol;
        while (*s == '\n' || *s == '\r') s++;
    }
    if (found) *ver_out = ver;
    return found;
}

static int xr_mig_append(char *out, size_t cap, size_t *pos, const char *src, size_t n) {
    if (!out || !pos || (!src && n > 0u)) return -EINVAL;
    if (n >= cap || *pos >= cap - n) return -ENOSPC;
    if (n > 0u) {
        memcpy(out + *pos, src, n);
        *pos += n;
    }
    out[*pos] = '\0';
    return 0;
}

static int xr_mig_read_bounded_reg(const char *path, char *buf, size_t cap, bool *exists_out) {
    if (!exists_out) return -EINVAL;
    *exists_out = false;
    if (buf && cap > 0u) buf[0] = '\0';
    if (!path || !path[0]) return 0;

    struct stat st;
    if (lstat(path, &st) != 0) {
        if (errno == ENOENT || errno == ENOTDIR) return 0;
        return -errno;
    }
    if (S_ISLNK(st.st_mode)) return -ELOOP;
    if (S_ISDIR(st.st_mode)) return -EISDIR;
    if (!S_ISREG(st.st_mode)) return -EPERM;
    if (st.st_size < 0 || (uint64_t)st.st_size >= (uint64_t)XR_AUDIO_MIG_MAX_BYTES) return -EFBIG;

    int fd = xr_open_reg_nofollow(path, O_RDONLY, 0);
    if (fd < 0) return fd;
    struct stat fst;
    if (fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode)) {
        close(fd);
        return -EPERM;
    }
    if (fst.st_size < 0 || (uint64_t)fst.st_size >= (uint64_t)XR_AUDIO_MIG_MAX_BYTES) {
        close(fd);
        return -EFBIG;
    }
    size_t want = (cap > 1u) ? (cap - 1u) : 0u;
    size_t got = 0u;
    while (got < want) {
        ssize_t r = read(fd, buf + got, want - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            close(fd);
            return e;
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    if (got == want) {
        char probe = 0;
        ssize_t pr;
        do {
            pr = read(fd, &probe, 1u);
        } while (pr < 0 && errno == EINTR);
        if (pr > 0) {
            close(fd);
            return -EFBIG;
        }
    }
    close(fd);
    if (got >= XR_AUDIO_MIG_MAX_BYTES) return -EFBIG;
    if (got > 0u && memchr(buf, '\0', got) != NULL) return -EINVAL;
    buf[got] = '\0';
    *exists_out = true;
    return 0;
}

static void xr_mig_fsync_parent_best_effort(const char *path) {
    if (!path || !path[0]) return;
    char dirp[512];
    int dn = snprintf(dirp, sizeof(dirp), "%s", path);
    if (dn <= 0 || (size_t)dn >= sizeof(dirp)) return;
    char *sl = strrchr(dirp, '/');
    if (!sl) return;
    if (sl == dirp) dirp[1] = '\0';
    else *sl = '\0';
    int dfd = open(dirp, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd >= 0) {
        (void)fsync(dfd);
        close(dfd);
    }
}

static int xr_mig_atomic_write_durable(const char *dst, const char *data, size_t len) {
    if (!dst || !dst[0] || (!data && len > 0u)) return -EINVAL;
    struct stat dst_st;
    if (lstat(dst, &dst_st) == 0 && !S_ISREG(dst_st.st_mode)) {
        return -EPERM;
    }

    static unsigned s_mig_seq = 0u;
    unsigned seq = __atomic_add_fetch(&s_mig_seq, 1u, __ATOMIC_RELAXED);
    char tmp_p[560];
    int tn = snprintf(tmp_p, sizeof(tmp_p), "%s.mig.%ld.%u", dst, (long)getpid(), seq);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp_p)) return -ENAMETOOLONG;

    struct stat tst;
    if (lstat(tmp_p, &tst) == 0) {
        if (!S_ISREG(tst.st_mode)) return -EPERM;
        (void)unlink(tmp_p);
    }

    /* Strictly zero fchmod/fchmodat (ELF gate fchmod=0): pass 0644 directly to open(). */
    int fd = open(tmp_p, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) return -errno;

    size_t off = 0u;
    int werr = 0;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            werr = -errno;
            break;
        }
        if (w == 0) {
            werr = -EIO;
            break;
        }
        off += (size_t)w;
    }
    if (werr == 0 && fsync(fd) != 0 && errno != EINVAL && errno != EROFS) {
        werr = -errno;
    }
    if (werr == 0) {
        /* Guarantee 0644 mode even under restrictive process umask (e.g. 0077) with zero
         * fchmod/fchmodat symbols (ELF gate fchmod=0) and fstat/lstat dev+ino match. */
        struct stat fst, ltst;
        if (fstat(fd, &fst) == 0 && lstat(tmp_p, &ltst) == 0 &&
            S_ISREG(ltst.st_mode) && ltst.st_dev == fst.st_dev && ltst.st_ino == fst.st_ino) {
            if ((fst.st_mode & 0777) != 0644) {
                (void)chmod(tmp_p, 0644);
            }
        }
    }
    if (close(fd) != 0 && werr == 0) {
        werr = -errno;
    }
    if (werr != 0) {
        (void)unlink(tmp_p);
        return werr;
    }
    if (lstat(dst, &dst_st) == 0 && !S_ISREG(dst_st.st_mode)) {
        (void)unlink(tmp_p);
        return -EPERM;
    }
    if (rename(tmp_p, dst) != 0) {
        int rerr = -errno;
        (void)unlink(tmp_p);
        return rerr;
    }
    xr_mig_fsync_parent_best_effort(dst);
    return 0;
}

static int xr_mig_build_profile_conf(const char *cur_buf, uint32_t target_ver,
                                     char *out, size_t out_cap, size_t *out_len) {
    if (!cur_buf || !out || out_cap < 64u || !out_len) return -EINVAL;
    size_t pos = 0u;
    out[0] = '\0';
    bool wrote_bp = false;
    bool wrote_ramp = false;
    bool wrote_ver = false;
    char ver_line[48];
    int vn = snprintf(ver_line, sizeof(ver_line), "audio_seed_version=%u\n", target_ver);
    if (vn <= 0 || (size_t)vn >= sizeof(ver_line)) return -EINVAL;

    /* Pre-scan last-value-wins effective headset_mute_ramp_ms so duplicate legacy lines
     * (e.g. 15 followed by 45) never downgrade a user's higher >=30ms setting. */
    uint32_t eff_ramp = XR_AUDIO_POP_GUARD_FADE_MS;
    {
        const char *scan = xr_mig_skip_bom(cur_buf);
        while (*scan) {
            const char *eol = scan;
            while (*eol && *eol != '\n') eol++;
            const char *line_end = eol;
            while (line_end > scan && line_end[-1] == '\r') line_end--;
            const char *k = NULL, *v = NULL;
            size_t kl = 0u, vl = 0u;
            if (xr_mig_parse_active_kv(scan, line_end, &k, &kl, &v, &vl) == 2 &&
                kl == 20u && memcmp(k, "headset_mute_ramp_ms", 20u) == 0) {
                uint32_t rval = 0u;
                if (xr_mig_parse_u32(v, vl, &rval)) {
                    eff_ramp = rval;
                }
            }
            scan = (*eol == '\n') ? (eol + 1) : eol;
        }
    }
    if (eff_ramp < XR_AUDIO_POP_GUARD_FADE_MS) eff_ramp = XR_AUDIO_POP_GUARD_FADE_MS;
    if (eff_ramp > 100u) eff_ramp = 100u;
    char ramp_line[48];
    int rn = snprintf(ramp_line, sizeof(ramp_line), "headset_mute_ramp_ms=%u\n", eff_ramp);
    if (rn <= 0 || (size_t)rn >= sizeof(ramp_line)) return -EINVAL;

    const char *s = xr_mig_skip_bom(cur_buf);
    while (*s) {
        const char *line = s;
        const char *eol = s;
        while (*eol && *eol != '\n') eol++;
        const char *line_end = eol;
        while (line_end > line && line_end[-1] == '\r') line_end--;

        const char *k = NULL, *v = NULL;
        size_t kl = 0u, vl = 0u;
        int kind = xr_mig_parse_active_kv(line, line_end, &k, &kl, &v, &vl);
        if (kind == 2 &&
            ((kl == 19u && memcmp(k, "usb_dac_bit_perfect", 19u) == 0) ||
             (kl == 18u && memcmp(k, "usb_dac_bitperfect", 18u) == 0))) {
            if (!wrote_bp) {
                int rc = xr_mig_append(out, out_cap, &pos, "usb_dac_bit_perfect=1\n", 22u);
                if (rc != 0) return rc;
                wrote_bp = true;
            }
        } else if (kind == 2 && kl == 20u && memcmp(k, "headset_mute_ramp_ms", 20u) == 0) {
            if (!wrote_ramp) {
                int rc = xr_mig_append(out, out_cap, &pos, ramp_line, (size_t)rn);
                if (rc != 0) return rc;
                wrote_ramp = true;
            }
        } else if (kind == 2 && kl == 18u && memcmp(k, "audio_seed_version", 18u) == 0) {
            if (!wrote_ver) {
                int rc = xr_mig_append(out, out_cap, &pos, ver_line, (size_t)vn);
                if (rc != 0) return rc;
                wrote_ver = true;
            }
        } else {
            int rc = xr_mig_append(out, out_cap, &pos, line, (size_t)(line_end - line));
            if (rc != 0) return rc;
            rc = xr_mig_append(out, out_cap, &pos, "\n", 1u);
            if (rc != 0) return rc;
        }
        s = (*eol == '\n') ? (eol + 1) : eol;
    }

    if (!wrote_bp) {
        int rc = xr_mig_append(out, out_cap, &pos, "usb_dac_bit_perfect=1\n", 22u);
        if (rc != 0) return rc;
    }
    if (!wrote_ramp) {
        int rc = xr_mig_append(out, out_cap, &pos, ramp_line, (size_t)rn);
        if (rc != 0) return rc;
    }
    if (!wrote_ver) {
        int rc = xr_mig_append(out, out_cap, &pos, ver_line, (size_t)vn);
        if (rc != 0) return rc;
    }
    *out_len = pos;
    return 0;
}

static int xr_mig_build_effects_conf(const char *cur_buf, char *out, size_t out_cap,
                                     size_t *out_len, bool *changed_out) {
    if (!cur_buf || !out || out_cap < 64u || !out_len || !changed_out) return -EINVAL;
    size_t pos = 0u;
    out[0] = '\0';
    bool changed = false;
    bool wrote_bp = false;
    bool wrote_bp_us = false;

    const char *s = xr_mig_skip_bom(cur_buf);
    while (*s) {
        const char *line = s;
        const char *eol = s;
        while (*eol && *eol != '\n') eol++;
        const char *line_end = eol;
        while (line_end > line && line_end[-1] == '\r') line_end--;

        const char *k = NULL, *v = NULL;
        size_t kl = 0u, vl = 0u;
        int kind = xr_mig_parse_active_kv(line, line_end, &k, &kl, &v, &vl);
        if (kind == 2 && kl == 18u && memcmp(k, "usb_dac_bitperfect", 18u) == 0) {
            if (!wrote_bp) {
                uint32_t bv = 0u;
                if (!xr_mig_parse_u32(v, vl, &bv) || bv == 0u) changed = true;
                int rc = xr_mig_append(out, out_cap, &pos, "usb_dac_bitperfect=1\n", 21u);
                if (rc != 0) return rc;
                wrote_bp = true;
            } else {
                changed = true;
            }
        } else if (kind == 2 && kl == 19u && memcmp(k, "usb_dac_bit_perfect", 19u) == 0) {
            if (!wrote_bp_us) {
                uint32_t bv = 0u;
                if (!xr_mig_parse_u32(v, vl, &bv) || bv == 0u) changed = true;
                int rc = xr_mig_append(out, out_cap, &pos, "usb_dac_bit_perfect=1\n", 22u);
                if (rc != 0) return rc;
                wrote_bp_us = true;
            } else {
                changed = true;
            }
        } else {
            int rc = xr_mig_append(out, out_cap, &pos, line, (size_t)(line_end - line));
            if (rc != 0) return rc;
            rc = xr_mig_append(out, out_cap, &pos, "\n", 1u);
            if (rc != 0) return rc;
        }
        s = (*eol == '\n') ? (eol + 1) : eol;
    }

    *out_len = pos;
    *changed_out = changed;
    return 0;
}

int xr_audio_migrate_legacy_confs_once(const char *profile_path,
                                       const char *effects_path,
                                       const char *marker_path) {
    char prof_buf[XR_AUDIO_MIG_MAX_BYTES];
    char fx_buf[XR_AUDIO_MIG_MAX_BYTES];
    char mk_buf[XR_AUDIO_MIG_MAX_BYTES];
    bool prof_exists = false, fx_exists = false, mk_exists = false;

    /* Pre-validate ALL existing targets fail-closed BEFORE mutating any file. */
    int rc = xr_mig_read_bounded_reg(profile_path, prof_buf, sizeof(prof_buf), &prof_exists);
    if (rc != 0) return rc;
    rc = xr_mig_read_bounded_reg(effects_path, fx_buf, sizeof(fx_buf), &fx_exists);
    if (rc != 0) return rc;
    rc = xr_mig_read_bounded_reg(marker_path, mk_buf, sizeof(mk_buf), &mk_exists);
    if (rc != 0) return rc;

    if (!prof_exists && !fx_exists) {
        return 0; /* Neither config exists yet: leave directory untouched */
    }

    bool has_marker_path = (marker_path && marker_path[0] != '\0');
    uint32_t mk_ver = 0u;
    uint32_t prof_ver = 0u;
    if (mk_exists) (void)xr_mig_get_seed_version(mk_buf, &mk_ver);
    if (prof_exists) (void)xr_mig_get_seed_version(prof_buf, &prof_ver);

    char ver_body[48];
    int vlen = snprintf(ver_body, sizeof(ver_body), "audio_seed_version=%u\n", XR_AUDIO_SEED_VERSION);
    if (vlen <= 0 || (size_t)vlen >= sizeof(ver_body)) return -EINVAL;

    /* Gate full-pair completion strictly on the sibling marker when configured, so a freshly
     * seeded audio_profile.conf (which ships audio_seed_version=2) NEVER causes migration to
     * skip a pre-existing legacy audio_effects.conf on Q5 preserve-/data upgrades! */
    if (has_marker_path) {
        if (mk_exists && mk_ver >= XR_AUDIO_SEED_VERSION) {
            return 0; /* Already migrated: strictly ZERO writes to profile/effects/marker */
        }
    } else if (prof_ver >= XR_AUDIO_SEED_VERSION) {
        return 0;
    }

    char out_buf[XR_AUDIO_MIG_MAX_BYTES + 256u];
    size_t out_len = 0u;
    bool prof_wrote = false;
    if (prof_exists && prof_ver < XR_AUDIO_SEED_VERSION) {
        rc = xr_mig_build_profile_conf(prof_buf, XR_AUDIO_SEED_VERSION, out_buf, sizeof(out_buf), &out_len);
        if (rc != 0) return rc;
        rc = xr_mig_atomic_write_durable(profile_path, out_buf, out_len);
        if (rc != 0) return rc;
        prof_wrote = true;
    }
    bool fx_changed = false;
    if (fx_exists) {
        rc = xr_mig_build_effects_conf(fx_buf, out_buf, sizeof(out_buf), &out_len, &fx_changed);
        if (rc != 0) return rc;
        if (fx_changed) {
            rc = xr_mig_atomic_write_durable(effects_path, out_buf, out_len);
            if (rc != 0) return rc;
        }
    }
    if (has_marker_path) {
        rc = xr_mig_atomic_write_durable(marker_path, ver_body, (size_t)vlen);
        if (rc != 0) return rc;
    }
    bridge_diag_logf("audio_seed_migrate mk=%u prof=%u->v%u prof_w=%d fx=%d fx_chg=%d",
                     mk_ver, prof_ver, XR_AUDIO_SEED_VERSION,
                     prof_wrote ? 1 : 0, fx_exists ? 1 : 0, fx_changed ? 1 : 0);
    return 0;
}

static void xr_audio_build_sibling_path(const char *base_path, const char *leaf,
                                        char *out, size_t out_cap) {
    if (!out || out_cap < 8u) return;
    out[0] = '\0';
    if (!base_path || !base_path[0] || !leaf || !leaf[0]) return;
    const char *sl = strrchr(base_path, '/');
    if (!sl) {
        snprintf(out, out_cap, "%s", leaf);
    } else if (sl == base_path) {
        snprintf(out, out_cap, "/%s", leaf);
    } else {
        snprintf(out, out_cap, "%.*s/%s", (int)(sl - base_path), base_path, leaf);
    }
}

#define XR_AUDIO_BT_SPAT_RPC_TIMEOUT_MS 200
#define XR_AUDIO_BT_SPAT_RETRY_MS       2000ull
#define XR_AUDIO_BT_SPAT_RETRY_MAX      10u
#define XR_AUDIO_PROFILE_MAX_BYTES      (XR_AUDIO_MIG_MAX_BYTES + 256u)

static bool xr_parse_u32_strict(const char *s, uint32_t *out) {
    if (!s || !out || s[0] == '\0') return false;
    uint64_t acc = 0ull;
    for (const char *p = s; *p != '\0'; ++p) {
        if (*p < '0' || *p > '9') return false;
        acc = (acc * 10ull) + (uint64_t)(*p - '0');
        if (acc > 0xFFFFFFFFull) return false;
    }
    *out = (uint32_t)acc;
    return true;
}

static bool xr_audio_resolve_ack_path(const struct xr_audio_ctx *ctx,
                                      const char *prof_path,
                                      char *out, size_t out_cap) {
    if (!ctx || !out || out_cap < 8u) return false;
    out[0] = '\0';
    const char *env_ack = getenv("DIJUN_AUDIO_BACKEND_ACK_PATH");
    if (env_ack && env_ack[0] != '\0') {
        int n = snprintf(out, out_cap, "%s", env_ack);
        return n > 0 && (size_t)n < out_cap;
    }
    if (ctx->bt_ack_path_override[0] != '\0') {
        int n = snprintf(out, out_cap, "%s", ctx->bt_ack_path_override);
        return n > 0 && (size_t)n < out_cap;
    }
    const char *env_prof = getenv("DIJUN_AUDIO_PROFILE_CONF");
    if (env_prof && env_prof[0] != '\0') {
        const char *base = (prof_path && prof_path[0] != '\0') ? prof_path : env_prof;
        xr_audio_build_sibling_path(base, "audio_backend_ack.state", out, out_cap);
        return out[0] != '\0';
    }
    if (ctx->mock_mode) return false;
    int n = snprintf(out, out_cap, "%s", XR_AUDIO_BACKEND_ACK_DEFAULT);
    return n > 0 && (size_t)n < out_cap;
}

static void xr_audio_resolve_bt_sock_path(const char *override_env,
                                          const char *ctx_override,
                                          const char *leaf_name,
                                          const char *default_path,
                                          char *out, size_t out_cap) {
    if (!out || out_cap < 8u) return;
    out[0] = '\0';
    const char *env = override_env ? getenv(override_env) : NULL;
    if (env && env[0] != '\0') {
        snprintf(out, out_cap, "%s", env);
        return;
    }
    if (ctx_override && ctx_override[0] != '\0') {
        snprintf(out, out_cap, "%s", ctx_override);
        return;
    }
    const char *audio_env = getenv("DIJUN_AUDIO_SOCK_PATH");
    if (audio_env && audio_env[0] != '\0') {
        xr_audio_build_sibling_path(audio_env, leaf_name, out, out_cap);
        if (out[0] != '\0') return;
    }
    snprintf(out, out_cap, "%s", default_path);
}

/* Atomic, symlink-safe (O_NOFOLLOW + openat + O_EXCL + fsync + renameat + parent fsync) writer
 * for /data/vendor/dijun/audio_backend_ack.state. Zero fchmod/fchmodat symbols (ELF gate=0). */
static int xr_audio_atomic_write_ack(const char *dst, const char *data, size_t len) {
    if (!dst || !dst[0] || (!data && len > 0u)) return -EINVAL;
    char leaf[256];
    int dfd = xr_open_parent_opath(dst, leaf, sizeof(leaf));
    if (dfd < 0) return dfd;

    struct stat dst_st;
    if (fstatat(dfd, leaf, &dst_st, AT_SYMLINK_NOFOLLOW) == 0 && !S_ISREG(dst_st.st_mode)) {
        close(dfd);
        return -EPERM;
    }

    static unsigned s_ack_seq = 0u;
    unsigned seq = __atomic_add_fetch(&s_ack_seq, 1u, __ATOMIC_RELAXED);
    char tmp_leaf[256];
    int tn = snprintf(tmp_leaf, sizeof(tmp_leaf), ".%s.tmp.%ld.%u",
                      leaf, (long)getpid(), seq);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp_leaf)) {
        close(dfd);
        return -ENAMETOOLONG;
    }

    struct stat tst;
    if (fstatat(dfd, tmp_leaf, &tst, AT_SYMLINK_NOFOLLOW) == 0) {
        if (!S_ISREG(tst.st_mode)) {
            close(dfd);
            return -EPERM;
        }
        (void)unlinkat(dfd, tmp_leaf, 0);
    }

    int fd = openat(dfd, tmp_leaf, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) {
        int e = -errno;
        close(dfd);
        return e;
    }

    size_t off = 0u;
    int werr = 0;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            werr = -errno;
            break;
        }
        if (w == 0) {
            werr = -EIO;
            break;
        }
        off += (size_t)w;
    }
    if (werr == 0 && fsync(fd) != 0 && errno != EINVAL && errno != EROFS) {
        werr = -errno;
    }
    if (werr == 0) {
        struct stat fst, ltst;
        if (fstat(fd, &fst) != 0 ||
            fstatat(dfd, tmp_leaf, &ltst, AT_SYMLINK_NOFOLLOW) != 0 ||
            !S_ISREG(ltst.st_mode) ||
            ltst.st_dev != fst.st_dev || ltst.st_ino != fst.st_ino) {
            werr = -EPERM;
        } else if ((fst.st_mode & 0777) != 0644) {
            char tmp_full[PATH_MAX];
            const char *sl = strrchr(dst, '/');
            int fn = -1;
            if (!sl) {
                fn = snprintf(tmp_full, sizeof(tmp_full), "%s", tmp_leaf);
            } else if (sl == dst) {
                fn = snprintf(tmp_full, sizeof(tmp_full), "/%s", tmp_leaf);
            } else {
                fn = snprintf(tmp_full, sizeof(tmp_full), "%.*s/%s",
                              (int)(sl - dst), dst, tmp_leaf);
            }
            if (fn <= 0 || (size_t)fn >= sizeof(tmp_full)) {
                werr = -ENAMETOOLONG;
            } else if (chmod(tmp_full, 0644) != 0) {
                werr = -errno;
            } else {
                struct stat fst2, ltst2;
                if (fstat(fd, &fst2) != 0 ||
                    fstatat(dfd, tmp_leaf, &ltst2, AT_SYMLINK_NOFOLLOW) != 0 ||
                    !S_ISREG(ltst2.st_mode) ||
                    ltst2.st_dev != fst.st_dev || ltst2.st_ino != fst.st_ino ||
                    (fst2.st_mode & 0777) != 0644) {
                    werr = -EPERM;
                }
            }
        }
    }
    if (close(fd) != 0 && werr == 0) {
        werr = -errno;
    }
    if (werr != 0) {
        (void)unlinkat(dfd, tmp_leaf, 0);
        close(dfd);
        return werr;
    }
    if (fstatat(dfd, leaf, &dst_st, AT_SYMLINK_NOFOLLOW) == 0 && !S_ISREG(dst_st.st_mode)) {
        (void)unlinkat(dfd, tmp_leaf, 0);
        close(dfd);
        return -EPERM;
    }
    if (renameat(dfd, tmp_leaf, dfd, leaf) != 0) {
        int rerr = -errno;
        (void)unlinkat(dfd, tmp_leaf, 0);
        close(dfd);
        return rerr;
    }
    /* dfd was opened with O_PATH (fsync on O_PATH returns EBADF on Linux); open a real
     * read-only directory descriptor via openat(dfd, ".") so parent dirfsync truly flushes. */
    int sync_dfd = openat(dfd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (sync_dfd < 0) {
        int serr = -errno;
        close(dfd);
        return serr;
    }
    int dir_sync_rc = 0;
    if (fsync(sync_dfd) != 0 && errno != EINVAL && errno != EROFS) {
        dir_sync_rc = -errno;
    }
    close(sync_dfd);
    close(dfd);
    return dir_sync_rc;
}

static int xr_bt_seqpacket_rpc(const char *sock_path,
                               const void *req_hdr, size_t hdr_len,
                               const void *req_pay, size_t pay_len,
                               void *rx_buf, size_t rx_cap, size_t *out_rx_len,
                               int timeout_ms) {
    if (out_rx_len) *out_rx_len = 0u;
    if (!sock_path || sock_path[0] == '\0' || !req_hdr || hdr_len == 0u) return -EINVAL;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    size_t plen = strlen(sock_path);
    if (plen >= sizeof(addr.sun_path)) return -ENAMETOOLONG;
    memcpy(addr.sun_path, sock_path, plen + 1u);

    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;

    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    int crc = 0;
    do {
        crc = connect(fd, (const struct sockaddr *)&addr, sizeof(addr));
    } while (crc != 0 && errno == EINTR);
    if (crc != 0) {
        int e = -errno;
        close(fd);
        return e;
    }

    struct iovec siov[2];
    int siov_cnt = 1;
    siov[0].iov_base = (void *)req_hdr;
    siov[0].iov_len = hdr_len;
    if (req_pay && pay_len > 0u) {
        siov[1].iov_base = (void *)req_pay;
        siov[1].iov_len = pay_len;
        siov_cnt = 2;
    }
    struct msghdr smsg;
    memset(&smsg, 0, sizeof(smsg));
    smsg.msg_iov = siov;
    smsg.msg_iovlen = (size_t)siov_cnt;

    ssize_t sn = -1;
    do {
        sn = sendmsg(fd, &smsg, MSG_NOSIGNAL);
    } while (sn < 0 && errno == EINTR);
    if (sn != (ssize_t)(hdr_len + pay_len)) {
        int e = (sn < 0) ? -errno : -EIO;
        close(fd);
        return e;
    }

    struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
    int prc = 0;
    do {
        prc = poll(&pfd, 1, timeout_ms);
    } while (prc < 0 && errno == EINTR);
    if (prc <= 0) {
        int e = (prc == 0) ? -ETIMEDOUT : -errno;
        close(fd);
        return e;
    }

    ssize_t rn = -1;
    do {
        rn = recv(fd, rx_buf, rx_cap, 0);
    } while (rn < 0 && errno == EINTR);
    int rerr = (rn < 0) ? -errno : 0;
    close(fd);
    if (rn < 0) return rerr;
    if (out_rx_len) *out_rx_len = (size_t)rn;
    return 0;
}

static int xr_bt_spat_rpc(const char *sock_path, uint16_t opcode, uint32_t req_id,
                          const void *pay, uint32_t pay_len,
                          struct dijun_spat_state_resp *out_st) {
    struct dijun_spat_ipc_hdr req;
    memset(&req, 0, sizeof(req));
    req.magic = DIJUN_SPAT_IPC_MAGIC;
    req.version = DIJUN_SPAT_IPC_VERSION;
    req.opcode = opcode;
    req.req_id = req_id;
    req.payload_len = pay_len;

    uint8_t rbuf[sizeof(struct dijun_spat_ipc_hdr) + sizeof(struct dijun_spat_state_resp) + 64u];
    size_t rlen = 0u;
    int rc = xr_bt_seqpacket_rpc(sock_path, &req, sizeof(req), pay, pay_len,
                                 rbuf, sizeof(rbuf), &rlen, XR_AUDIO_BT_SPAT_RPC_TIMEOUT_MS);
    if (rc != 0) return rc;
    if (rlen < sizeof(struct dijun_spat_ipc_hdr)) return -EPROTO;

    struct dijun_spat_ipc_hdr rh;
    memcpy(&rh, rbuf, sizeof(rh));
    if (rh.magic != DIJUN_SPAT_IPC_MAGIC || rh.version != DIJUN_SPAT_IPC_VERSION ||
        rh.opcode != opcode || rh.req_id != req_id ||
        sizeof(rh) + rh.payload_len > rlen) {
        return -EPROTO;
    }
    if (rh.status != 0) return rh.status;
    if (out_st) {
        if (rh.payload_len != sizeof(*out_st)) return -EPROTO;
        memcpy(out_st, rbuf + sizeof(rh), sizeof(*out_st));
    }
    return 0;
}

static int xr_bt_ht_rpc(const char *sock_path, uint16_t opcode, uint32_t req_id) {
    struct dijun_ht_ipc_hdr req;
    memset(&req, 0, sizeof(req));
    req.magic = DIJUN_HT_IPC_MAGIC;
    req.version = DIJUN_HT_IPC_VER;
    req.opcode = opcode;
    req.req_id = req_id;
    req.payload_len = 0u;

    uint8_t rbuf[sizeof(struct dijun_ht_ipc_hdr) + 64u];
    size_t rlen = 0u;
    int rc = xr_bt_seqpacket_rpc(sock_path, &req, sizeof(req), NULL, 0u,
                                 rbuf, sizeof(rbuf), &rlen, XR_AUDIO_BT_SPAT_RPC_TIMEOUT_MS);
    if (rc != 0) return rc;
    if (rlen < sizeof(struct dijun_ht_ipc_hdr)) return -EPROTO;

    struct dijun_ht_ipc_hdr rh;
    memcpy(&rh, rbuf, sizeof(rh));
    if (rh.magic != DIJUN_HT_IPC_MAGIC || rh.version != DIJUN_HT_IPC_VER ||
        rh.opcode != opcode || rh.req_id != req_id) {
        return -EPROTO;
    }
    return rh.status;
}

static bool xr_bt_err_is_unreachable(int rc) {
    return (rc == -ENOENT || rc == -ECONNREFUSED || rc == -ENOTSOCK);
}

static bool xr_bt_err_is_transient(int rc) {
    return (rc == -ENOENT || rc == -ECONNREFUSED || rc == -EAGAIN ||
            rc == -EWOULDBLOCK || rc == -ETIMEDOUT || rc == -ECONNRESET);
}

struct xr_bt_spat_sync_snap {
    bool     async_mode;
    bool     route_revoked_disable;
    uint32_t want_sp;
    uint32_t want_ht;
    uint32_t in_seq;
    uint32_t dax3_ui;
    uint32_t codec;
    int32_t  spatial_dap_rc;
    uint64_t gen;
    uint32_t prev_applied_sp;
    uint32_t prev_applied_ht;
    uint32_t prev_applied_seq;
    uint32_t prev_route_seen;
    uint32_t prev_cmode_seen;
    char     spat_sock[256];
    char     ht_sock[256];
    char     prof_path[256];
    char     ack_override[256];
};

static int xr_audio_bt_spat_apply_once(struct xr_audio_ctx *ctx,
                                       const struct xr_bt_spat_sync_snap *s,
                                       uint32_t *out_applied_sp,
                                       uint32_t *out_applied_ht,
                                       uint32_t *out_applied_seq,
                                       bool *out_wrote_ack,
                                       bool *out_retryable) {
    if (!ctx || !s) return -EINVAL;
    static uint32_t s_bt_rpc_seq = 0u;
    if (out_wrote_ack) *out_wrote_ack = false;
    if (out_retryable) *out_retryable = false;

    uint32_t cur_route = __atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE);
    uint32_t cur_cmode = __atomic_load_n(&ctx->call_mode, __ATOMIC_ACQUIRE);
    bool route_allows_spatial = (cur_route == DIJUN_AUDIO_ROUTE_BT_A2DP) &&
                                (cur_cmode != DIJUN_AUDIO_MODE_IN_CALL) &&
                                (cur_cmode != DIJUN_AUDIO_MODE_IN_COMMUNICATION);

    uint32_t eff_sp = (s->route_revoked_disable ||
                       (!route_allows_spatial && s->prev_applied_sp != 0u))
                          ? 0u
                          : (s->want_sp ? 1u : 0u);
    /* Contract B Fail-Closed invariant: bt_head_tracker_enable MUST be 0 when spatial == 0 */
    uint32_t eff_ht = (eff_sp != 0u && s->want_ht != 0u) ? 1u : 0u;
    uint32_t new_app_sp = s->prev_applied_sp;
    uint32_t new_app_ht = s->prev_applied_ht;
    uint32_t new_app_seq = s->prev_applied_seq;

    /* Revoke/disable MUST take precedence over stale spatial_dap_rc != 0; only block enable. */
    if (eff_sp != 0u && s->spatial_dap_rc != 0) {
        return s->spatial_dap_rc;
    }

    struct dijun_audio_spatial_mutex_cfg sm;
    xr_audio_get_spatial_mutex(ctx, &sm);
    uint32_t codec = s->codec ? s->codec
                              : (sm.bt_codec_type ? sm.bt_codec_type : DIJUN_BT_CODEC_LDAC);

    if (eff_sp != 0u) {
        bool already_active = (s->prev_applied_sp == 1u) &&
                              (s->prev_applied_ht == eff_ht) &&
                              (!s->async_mode || sm.dax3_spatial_bypass != 0u);
        if (!already_active) {
            struct dijun_spat_cfg_req cfg;
            memset(&cfg, 0, sizeof(cfg));
            cfg.sample_rate_hz = 48000u;
            cfg.input_channels = 2u;
            cfg.bt_codec_type = codec;
            cfg.enable_spatial = 1u;
            cfg.enable_head_track = eff_ht;

            struct dijun_spat_state_resp resp;
            memset(&resp, 0, sizeof(resp));
            uint32_t rid = __atomic_add_fetch(&s_bt_rpc_seq, 1u, __ATOMIC_RELAXED);
            int rc = xr_bt_spat_rpc(s->spat_sock, DIJUN_SPAT_OP_CONFIGURE, rid,
                                    &cfg, (uint32_t)sizeof(cfg), &resp);
            if (rc != 0) {
                if (out_retryable && route_allows_spatial && xr_bt_err_is_transient(rc)) {
                    *out_retryable = true;
                }
                bridge_diag_logf("bt_spat_sync enable failed rc=%d route=%u cmode=%u",
                                 rc, cur_route, cur_cmode);
                return rc;
            }
            if (s->async_mode) {
                uint32_t chk_route = __atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE);
                uint32_t chk_cmode = __atomic_load_n(&ctx->call_mode, __ATOMIC_ACQUIRE);
                bool chk_allow = (chk_route == DIJUN_AUDIO_ROUTE_BT_A2DP) &&
                                 (chk_cmode != DIJUN_AUDIO_MODE_IN_CALL) &&
                                 (chk_cmode != DIJUN_AUDIO_MODE_IN_COMMUNICATION);
                if (!chk_allow) {
                    /* If route/call_mode revoked while CONFIGURE(1) was in flight, record active
                     * state so the immediate follow-up disable pass tears down spatializer cleanly. */
                    if (out_applied_sp) *out_applied_sp = 1u;
                    if (out_applied_ht) *out_applied_ht = eff_ht;
                    if (__atomic_load_n(&ctx->bt_spat_lock_inited, __ATOMIC_ACQUIRE)) {
                        pthread_mutex_lock(&ctx->bt_spat_lock);
                        ctx->bt_spat_route_revoked_pending = true;
                        ctx->bt_spat_dirty = true;
                        pthread_mutex_unlock(&ctx->bt_spat_lock);
                    }
                    bridge_diag_logf("bt_spat_sync enable revoked in-flight route=%u cmode=%u",
                                     chk_route, chk_cmode);
                    return -ECANCELED;
                }
            }
            if (resp.engine_state != XR_SPAT_STATE_LIBSWSPATIALIZERAIDL ||
                resp.active == 0u ||
                resp.dax3_mutex_held == 0u ||
                ((eff_ht != 0u) != (resp.head_tracking_on != 0u))) {
                bridge_diag_logf("bt_spat_sync fail-closed eng=%u active=%u mutex=%u ht=%u want_ht=%u",
                                 resp.engine_state, resp.active, resp.dax3_mutex_held,
                                 resp.head_tracking_on, eff_ht);
                return -ENODEV;
            }
            if (s->async_mode) {
                xr_audio_get_spatial_mutex(ctx, &sm);
                if (sm.dax3_spatial_bypass == 0u) {
                    bridge_diag_logf("bt_spat_sync local dax3_spatial_bypass not held");
                    return -EBUSY;
                }
            }
        }
        new_app_sp = 1u;
        new_app_ht = eff_ht;

        /* Edge-triggered monotonic recenter (only when spatial=1 AND head_tracker=1) */
        if (dijun_r4p10_bt_recenter_should_trigger(true, eff_ht != 0u,
                                                   s->in_seq, s->prev_applied_seq) &&
            s->in_seq > s->prev_applied_seq) {
            uint32_t rid_ht = __atomic_add_fetch(&s_bt_rpc_seq, 1u, __ATOMIC_RELAXED);
            int rrc = xr_bt_ht_rpc(s->ht_sock, DIJUN_HT_OP_RECENTER, rid_ht);
            if (rrc != 0) {
                uint32_t rid_sp = __atomic_add_fetch(&s_bt_rpc_seq, 1u, __ATOMIC_RELAXED);
                rrc = xr_bt_spat_rpc(s->spat_sock, DIJUN_SPAT_OP_RECENTER, rid_sp,
                                     NULL, 0u, NULL);
            }
            if (rrc != 0) {
                if (out_retryable && route_allows_spatial && xr_bt_err_is_transient(rrc)) {
                    *out_retryable = true;
                }
                if (out_applied_sp) *out_applied_sp = new_app_sp;
                if (out_applied_ht) *out_applied_ht = new_app_ht;
                if (out_applied_seq) *out_applied_seq = new_app_seq;
                bridge_diag_logf("bt_spat_sync recenter failed seq=%u rc=%d", s->in_seq, rrc);
                return rrc;
            }
            new_app_seq = s->in_seq;
        }
    } else {
        /* Spatial disabled: force head tracker OFF and never trigger recenter */
        bool need_disable_rpc = (s->prev_applied_sp != 0u) ||
                                (s->prev_applied_ht != 0u) ||
                                (sm.dax3_spatial_bypass != 0u) ||
                                (sm.spatial_active != 0u);
        if (s->prev_applied_sp != 0u || s->prev_applied_ht != 0u) {
            uint32_t rid_ht = __atomic_add_fetch(&s_bt_rpc_seq, 1u, __ATOMIC_RELAXED);
            (void)xr_bt_ht_rpc(s->ht_sock, DIJUN_HT_OP_DISCONNECT, rid_ht);
        }
        if (need_disable_rpc) {
            struct dijun_spat_cfg_req cfg;
            memset(&cfg, 0, sizeof(cfg));
            cfg.sample_rate_hz = 48000u;
            cfg.input_channels = 2u;
            cfg.bt_codec_type = codec;
            cfg.enable_spatial = 0u;
            cfg.enable_head_track = 0u;

            struct dijun_spat_state_resp resp;
            memset(&resp, 0, sizeof(resp));
            uint32_t rid = __atomic_add_fetch(&s_bt_rpc_seq, 1u, __ATOMIC_RELAXED);
            int rc = xr_bt_spat_rpc(s->spat_sock, DIJUN_SPAT_OP_CONFIGURE, rid,
                                    &cfg, (uint32_t)sizeof(cfg), &resp);
            if (rc == 0) {
                if (resp.active != 0u || resp.dax3_mutex_held != 0u) {
                    if (out_retryable) *out_retryable = true;
                    bridge_diag_logf("bt_spat_sync disable refused active=%u mutex=%u",
                                     resp.active, resp.dax3_mutex_held);
                    return -EBUSY;
                }
            } else if (xr_bt_err_is_unreachable(rc)) {
                /* Worker already exited / absent: force-clear any stale local mutex */
                if (sm.dax3_spatial_bypass != 0u || sm.spatial_active != 0u) {
                    struct dijun_audio_spatial_mutex_cfg clr;
                    memset(&clr, 0, sizeof(clr));
                    clr.flags = DIJUN_SPAT_MUTEX_FLAG_FORCE_CLEAR;
                    (void)xr_audio_set_spatial_mutex_owned(ctx, &clr, 0u, 0ull, NULL);
                }
            } else {
                if (out_retryable && xr_bt_err_is_transient(rc)) {
                    *out_retryable = true;
                }
                bridge_diag_logf("bt_spat_sync disable failed rc=%d", rc);
                return rc;
            }
        }
        new_app_sp = 0u;
        new_app_ht = 0u;
        if (s->spatial_dap_rc != 0) {
            if (out_applied_sp) *out_applied_sp = 0u;
            if (out_applied_ht) *out_applied_ht = 0u;
            if (out_applied_seq) *out_applied_seq = new_app_seq;
            return s->spatial_dap_rc;
        }
    }

    if (out_applied_sp) *out_applied_sp = new_app_sp;
    if (out_applied_ht) *out_applied_ht = new_app_ht;
    if (out_applied_seq) *out_applied_seq = new_app_seq;

    /* Pre-ACK guard: re-verify live route, call mode, revoke latch and generation before writing ACK */
    if (__atomic_load_n(&ctx->bt_spat_lock_inited, __ATOMIC_ACQUIRE)) {
        uint32_t pre_route = __atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE);
        uint32_t pre_cmode = __atomic_load_n(&ctx->call_mode, __ATOMIC_ACQUIRE);
        bool pre_allow = (pre_route == DIJUN_AUDIO_ROUTE_BT_A2DP) &&
                         (pre_cmode != DIJUN_AUDIO_MODE_IN_CALL) &&
                         (pre_cmode != DIJUN_AUDIO_MODE_IN_COMMUNICATION);
        bool superseded = false;
        pthread_mutex_lock(&ctx->bt_spat_lock);
        if (new_app_sp != 0u) {
            if (ctx->bt_spat_route_revoked_pending ||
                ctx->bt_spat_desired_gen != s->gen ||
                ctx->bt_spat_desired_enable == 0u ||
                !pre_allow) {
                superseded = true;
                ctx->bt_spat_dirty = true;
                if (!pre_allow || ctx->bt_spat_route_revoked_pending) {
                    ctx->bt_spat_route_revoked_pending = true;
                }
            }
        } else {
            if (ctx->bt_spat_desired_gen != s->gen ||
                (pre_allow && ctx->bt_spat_desired_enable != 0u &&
                 !ctx->bt_spat_route_revoked_pending)) {
                superseded = true;
                ctx->bt_spat_dirty = true;
            }
        }
        pthread_mutex_unlock(&ctx->bt_spat_lock);
        if (superseded) {
            bridge_diag_logf("bt_spat_sync pre-ack superseded sp=%u route=%u cmode=%u",
                             new_app_sp, pre_route, pre_cmode);
            return -ECANCELED;
        }
    }

    char ack_path[512];
    bool have_ack_path = false;
    if (s->ack_override[0] != '\0') {
        int an = snprintf(ack_path, sizeof(ack_path), "%s", s->ack_override);
        have_ack_path = (an > 0 && (size_t)an < sizeof(ack_path));
    } else {
        have_ack_path = xr_audio_resolve_ack_path(ctx, s->prof_path, ack_path, sizeof(ack_path));
    }
    if (have_ack_path) {
        char ack_buf[256];
        int alen = snprintf(ack_buf, sizeof(ack_buf),
                            DIJUN_R4P10_AUDIO_KEY_SPATIAL_DAP_PROFILE "=%u\n"
                            DIJUN_R4P10_AUDIO_KEY_BT_SPATIAL_ENABLE "=%u\n"
                            DIJUN_R4P10_AUDIO_KEY_BT_HEAD_TRACKER_ENABLE "=%u\n"
                            DIJUN_R4P10_AUDIO_KEY_BT_HT_RECENTER_SEQ "=%u\n",
                            s->dax3_ui, new_app_sp, new_app_ht, new_app_seq);
        if (alen <= 0 || (size_t)alen >= sizeof(ack_buf)) {
            return -ENOSPC;
        }
        int wrc = xr_audio_atomic_write_ack(ack_path, ack_buf, (size_t)alen);
        if (wrc != 0) {
            bridge_diag_logf("bt_spat_sync ack write failed path=%s rc=%d", ack_path, wrc);
            return wrc;
        }
        if (out_wrote_ack) *out_wrote_ack = true;
    }

    /* Post-ACK guard: if revoked or superseded during atomic rename, trigger immediate re-sync */
    if (new_app_sp != 0u && __atomic_load_n(&ctx->bt_spat_lock_inited, __ATOMIC_ACQUIRE)) {
        uint32_t post_route = __atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE);
        uint32_t post_cmode = __atomic_load_n(&ctx->call_mode, __ATOMIC_ACQUIRE);
        bool post_allow = (post_route == DIJUN_AUDIO_ROUTE_BT_A2DP) &&
                          (post_cmode != DIJUN_AUDIO_MODE_IN_CALL) &&
                          (post_cmode != DIJUN_AUDIO_MODE_IN_COMMUNICATION);
        bool post_revoked = false;
        pthread_mutex_lock(&ctx->bt_spat_lock);
        if (ctx->bt_spat_route_revoked_pending ||
            ctx->bt_spat_desired_gen != s->gen ||
            ctx->bt_spat_desired_enable == 0u ||
            !post_allow) {
            post_revoked = true;
            ctx->bt_spat_dirty = true;
            if (!post_allow || ctx->bt_spat_route_revoked_pending) {
                ctx->bt_spat_route_revoked_pending = true;
            }
        }
        pthread_mutex_unlock(&ctx->bt_spat_lock);
        if (post_revoked) {
            if (out_wrote_ack) *out_wrote_ack = false;
            bridge_diag_logf("bt_spat_sync post-ack revoked route=%u cmode=%u",
                             post_route, post_cmode);
            return -ECANCELED;
        }
    }

    bridge_diag_logf("bt_spat_sync ok dax3=%u sp=%u ht=%u seq=%u route=%u ack=%d",
                     s->dax3_ui, new_app_sp, new_app_ht, new_app_seq, cur_route,
                     (out_wrote_ack && *out_wrote_ack) ? 1 : 0);
    return 0;
}

static void xr_audio_bt_spat_fill_snap_locked(struct xr_audio_ctx *ctx,
                                              struct xr_bt_spat_sync_snap *snap) {
    memset(snap, 0, sizeof(*snap));
    snap->async_mode = ctx->bt_spat_async_enabled;
    snap->route_revoked_disable = ctx->bt_spat_route_revoked_pending;
    snap->want_sp = ctx->bt_spat_desired_enable;
    snap->want_ht = ctx->bt_spat_desired_ht;
    snap->in_seq = ctx->bt_spat_desired_recenter_seq;
    snap->dax3_ui = ctx->bt_spat_desired_dax3_ui;
    snap->codec = ctx->bt_spat_desired_codec;
    snap->spatial_dap_rc = ctx->bt_spat_desired_spatial_dap_rc;
    snap->gen = ctx->bt_spat_desired_gen;
    snap->prev_applied_sp = ctx->bt_spat_applied_enable;
    snap->prev_applied_ht = ctx->bt_spat_applied_ht;
    snap->prev_applied_seq = ctx->bt_spat_applied_recenter_seq;
    snap->prev_route_seen = ctx->bt_spat_last_route_seen;
    snap->prev_cmode_seen = ctx->bt_spat_last_cmode_seen;
    snprintf(snap->spat_sock, sizeof(snap->spat_sock), "%s", ctx->bt_spat_sock_path);
    snprintf(snap->ht_sock, sizeof(snap->ht_sock), "%s", ctx->bt_ht_sock_path);
    snprintf(snap->prof_path, sizeof(snap->prof_path), "%s", ctx->bt_prof_path_snapshot);
    snprintf(snap->ack_override, sizeof(snap->ack_override), "%s", ctx->bt_ack_path_override);
}

static void *xr_audio_bt_spat_worker_fn(void *arg) {
    struct xr_audio_ctx *ctx = (struct xr_audio_ctx *)arg;
    for (;;) {
        struct xr_bt_spat_sync_snap snap;
        pthread_mutex_lock(&ctx->bt_spat_lock);
        while (!ctx->bt_spat_stop && !ctx->bt_spat_dirty) {
            pthread_cond_wait(&ctx->bt_spat_cv, &ctx->bt_spat_lock);
        }
        if (ctx->bt_spat_stop) {
            pthread_mutex_unlock(&ctx->bt_spat_lock);
            break;
        }
        xr_audio_bt_spat_fill_snap_locked(ctx, &snap);
        ctx->bt_spat_dirty = false;
        ctx->bt_spat_route_revoked_pending = false;
        ctx->bt_spat_inflight = true;
        pthread_mutex_unlock(&ctx->bt_spat_lock);

        uint32_t new_sp = snap.prev_applied_sp;
        uint32_t new_ht = snap.prev_applied_ht;
        uint32_t new_seq = snap.prev_applied_seq;
        bool wrote_ack = false;
        bool retryable = false;
        int rc = xr_audio_bt_spat_apply_once(ctx, &snap, &new_sp, &new_ht, &new_seq,
                                             &wrote_ack, &retryable);

        pthread_mutex_lock(&ctx->bt_spat_lock);
        ctx->bt_spat_inflight = false;
        ctx->bt_spat_applied_enable = new_sp;
        ctx->bt_spat_applied_ht = new_ht;
        ctx->bt_spat_applied_recenter_seq = new_seq;
        ctx->bt_spat_last_rc = rc;
        ctx->bt_spat_last_try_ms = br_mono_ms();
        if (rc == 0 && !ctx->bt_spat_dirty && !ctx->bt_spat_route_revoked_pending) {
            ctx->bt_spat_applied_dax3_ui = snap.dax3_ui;
            ctx->bt_spat_applied_gen = snap.gen;
            ctx->bt_spat_need_retry = false;
            ctx->bt_spat_retry_count = 0u;
            if (wrote_ack) ctx->bt_spat_ack_written_once = true;
        } else if (rc == -ECANCELED) {
            /* Superseded by newer config/revoke: keep dirty=true so next loop executes immediately */
            ctx->bt_spat_dirty = true;
            ctx->bt_spat_need_retry = false;
        } else if (rc != 0) {
            ctx->bt_spat_need_retry = retryable && (ctx->bt_spat_retry_count < XR_AUDIO_BT_SPAT_RETRY_MAX);
        }
        pthread_mutex_unlock(&ctx->bt_spat_lock);
    }
    return NULL;
}

void xr_audio_enable_bt_spat_async(struct xr_audio_ctx *ctx, const char *sock_dir) {
    if (!ctx || !__atomic_load_n(&ctx->initialized, __ATOMIC_ACQUIRE) ||
        !__atomic_load_n(&ctx->bt_spat_lock_inited, __ATOMIC_ACQUIRE)) {
        return;
    }
    uint32_t cur_route = __atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE);
    uint32_t cur_cmode = __atomic_load_n(&ctx->call_mode, __ATOMIC_ACQUIRE);
    pthread_mutex_lock(&ctx->bt_spat_lock);
    ctx->bt_spat_async_enabled = true;
    if (sock_dir && sock_dir[0] != '\0') {
        char sp[256], hp[256];
        snprintf(sp, sizeof(sp), "%s/spatializer.v1", sock_dir);
        snprintf(hp, sizeof(hp), "%s/headtracker.v1", sock_dir);
        xr_audio_resolve_bt_sock_path("DIJUN_SPATIALIZER_SOCK_PATH", sp,
                                      "spatializer.v1", XR_SPAT_SOCK_DEFAULT,
                                      ctx->bt_spat_sock_path, sizeof(ctx->bt_spat_sock_path));
        xr_audio_resolve_bt_sock_path("DIJUN_HT_SOCK_PATH", hp,
                                      "headtracker.v1", XR_HT_SOCK_DEFAULT,
                                      ctx->bt_ht_sock_path, sizeof(ctx->bt_ht_sock_path));
    }
    ctx->bt_spat_last_route_seen = cur_route;
    ctx->bt_spat_last_cmode_seen = cur_cmode;
    __atomic_store_n(&ctx->bt_spat_last_route_atomic, cur_route, __ATOMIC_RELEASE);
    __atomic_store_n(&ctx->bt_spat_last_cmode_atomic, cur_cmode, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&ctx->bt_spat_lock);
}

void xr_audio_stop_bt_spat_worker(struct xr_audio_ctx *ctx) {
    if (!ctx || !__atomic_load_n(&ctx->initialized, __ATOMIC_ACQUIRE) ||
        !__atomic_load_n(&ctx->bt_spat_lock_inited, __ATOMIC_ACQUIRE)) {
        return;
    }
    pthread_mutex_lock(&ctx->bt_spat_lock);
    if (!ctx->bt_spat_worker_started) {
        ctx->bt_spat_stop = true;
        pthread_mutex_unlock(&ctx->bt_spat_lock);
        return;
    }
    ctx->bt_spat_stop = true;
    pthread_t tid = ctx->bt_spat_tid;
    ctx->bt_spat_worker_started = false;
    pthread_cond_broadcast(&ctx->bt_spat_cv);
    pthread_mutex_unlock(&ctx->bt_spat_lock);
    (void)pthread_join(tid, NULL);
}

int xr_audio_get_bt_spat_state(struct xr_audio_ctx *ctx,
                               uint32_t *out_enable,
                               uint32_t *out_ht,
                               uint32_t *out_recenter_seq,
                               uint32_t *out_applied_enable,
                               uint32_t *out_applied_ht,
                               uint32_t *out_applied_recenter_seq,
                               int32_t  *out_last_rc) {
    if (!ctx || !__atomic_load_n(&ctx->initialized, __ATOMIC_ACQUIRE) ||
        !__atomic_load_n(&ctx->bt_spat_lock_inited, __ATOMIC_ACQUIRE)) {
        return -EINVAL;
    }
    pthread_mutex_lock(&ctx->bt_spat_lock);
    if (out_enable) *out_enable = ctx->bt_spat_desired_enable;
    if (out_ht) *out_ht = ctx->bt_spat_desired_ht;
    if (out_recenter_seq) *out_recenter_seq = ctx->bt_spat_desired_recenter_seq;
    if (out_applied_enable) *out_applied_enable = ctx->bt_spat_applied_enable;
    if (out_applied_ht) *out_applied_ht = ctx->bt_spat_applied_ht;
    if (out_applied_recenter_seq) *out_applied_recenter_seq = ctx->bt_spat_applied_recenter_seq;
    if (out_last_rc) *out_last_rc = ctx->bt_spat_last_rc;
    pthread_mutex_unlock(&ctx->bt_spat_lock);
    return 0;
}

static void xr_audio_bt_spat_notify_route_or_mode(struct xr_audio_ctx *ctx) {
    if (!ctx || !__atomic_load_n(&ctx->initialized, __ATOMIC_ACQUIRE) ||
        !__atomic_load_n(&ctx->bt_spat_lock_inited, __ATOMIC_ACQUIRE)) {
        return;
    }
    uint32_t cur_route = __atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE);
    uint32_t cur_cmode = __atomic_load_n(&ctx->call_mode, __ATOMIC_ACQUIRE);
    if (cur_route == __atomic_load_n(&ctx->bt_spat_last_route_atomic, __ATOMIC_ACQUIRE) &&
        cur_cmode == __atomic_load_n(&ctx->bt_spat_last_cmode_atomic, __ATOMIC_ACQUIRE)) {
        return;
    }
    bool allow_now = (cur_route == DIJUN_AUDIO_ROUTE_BT_A2DP) &&
                     (cur_cmode != DIJUN_AUDIO_MODE_IN_CALL) &&
                     (cur_cmode != DIJUN_AUDIO_MODE_IN_COMMUNICATION);

    pthread_mutex_lock(&ctx->bt_spat_lock);
    bool allow_prev = (ctx->bt_spat_last_route_seen == DIJUN_AUDIO_ROUTE_BT_A2DP) &&
                      (ctx->bt_spat_last_cmode_seen != DIJUN_AUDIO_MODE_IN_CALL) &&
                      (ctx->bt_spat_last_cmode_seen != DIJUN_AUDIO_MODE_IN_COMMUNICATION);
    ctx->bt_spat_last_route_seen = cur_route;
    ctx->bt_spat_last_cmode_seen = cur_cmode;
    __atomic_store_n(&ctx->bt_spat_last_route_atomic, cur_route, __ATOMIC_RELEASE);
    __atomic_store_n(&ctx->bt_spat_last_cmode_atomic, cur_cmode, __ATOMIC_RELEASE);
    if (!ctx->bt_spat_async_enabled || ctx->bt_spat_stop || !ctx->bt_spat_has_profile_keys) {
        pthread_mutex_unlock(&ctx->bt_spat_lock);
        return;
    }
    bool wake = false;
    if (allow_now && !allow_prev && ctx->bt_spat_desired_enable != 0u) {
        ctx->bt_spat_route_revoked_pending = false;
        ctx->bt_spat_retry_count = 0u;
        ctx->bt_spat_need_retry = false;
        ctx->bt_spat_dirty = true;
        wake = true;
    } else if (!allow_now &&
               (ctx->bt_spat_applied_enable != 0u ||
                ctx->bt_spat_inflight ||
                (allow_prev && ctx->bt_spat_desired_enable != 0u))) {
        ctx->bt_spat_route_revoked_pending = true;
        ctx->bt_spat_retry_count = 0u;
        ctx->bt_spat_need_retry = false;
        ctx->bt_spat_dirty = true;
        wake = true;
    }
    if (wake && !ctx->bt_spat_worker_started) {
        if (pthread_create(&ctx->bt_spat_tid, NULL, xr_audio_bt_spat_worker_fn, ctx) == 0) {
            ctx->bt_spat_worker_started = true;
        }
    }
    if (wake && ctx->bt_spat_worker_started) {
        pthread_cond_signal(&ctx->bt_spat_cv);
    }
    pthread_mutex_unlock(&ctx->bt_spat_lock);
}

static void xr_audio_reload_profile_conf_ex(struct xr_audio_ctx *ctx, bool force,
                                            bool allow_sync_io) {
    if (!ctx) return;
    const char *env_prof = getenv("DIJUN_AUDIO_PROFILE_CONF");
    if ((!env_prof || env_prof[0] == '\0') && ctx->mock_mode) {
        return;
    }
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
    uint64_t prev_ino = ctx->profile_ino;
    int64_t prev_size = ctx->profile_size;
    pthread_mutex_unlock(&ctx->profile_lock);

    const char *path = (env_prof && env_prof[0] != '\0') ? env_prof : XR_AUDIO_PROFILE_CONF_DEFAULT;

    struct stat st;
    if (xr_stat_reg_nofollow(path, &st) != 0) {
        pthread_mutex_lock(&ctx->profile_lock);
        ctx->profile_file_present = false;
        pthread_mutex_unlock(&ctx->profile_lock);
        return;
    }
    int64_t ms = (int64_t)st.st_mtim.tv_sec;
    int64_t mn = (int64_t)st.st_mtim.tv_nsec;
    uint64_t ino = (uint64_t)st.st_ino;
    int64_t fsz = (int64_t)st.st_size;
    if (!force && was_present && ms == prev_sec && mn == prev_nsec &&
        ino == prev_ino && fsz == prev_size) {
        if (__atomic_load_n(&ctx->initialized, __ATOMIC_ACQUIRE) &&
            __atomic_load_n(&ctx->bt_spat_lock_inited, __ATOMIC_ACQUIRE)) {
            pthread_mutex_lock(&ctx->bt_spat_lock);
            if (ctx->bt_spat_async_enabled && !ctx->bt_spat_stop &&
                ctx->bt_spat_need_retry && ctx->bt_spat_retry_count < XR_AUDIO_BT_SPAT_RETRY_MAX &&
                now_ms >= ctx->bt_spat_last_try_ms &&
                (now_ms - ctx->bt_spat_last_try_ms) >= XR_AUDIO_BT_SPAT_RETRY_MS) {
                ctx->bt_spat_retry_count++;
                ctx->bt_spat_dirty = true;
                if (!ctx->bt_spat_worker_started) {
                    if (pthread_create(&ctx->bt_spat_tid, NULL, xr_audio_bt_spat_worker_fn, ctx) == 0) {
                        ctx->bt_spat_worker_started = true;
                    }
                }
                if (ctx->bt_spat_worker_started) {
                    pthread_cond_signal(&ctx->bt_spat_cv);
                }
            }
            pthread_mutex_unlock(&ctx->bt_spat_lock);
        }
        return;
    }

    if (fsz > (int64_t)XR_AUDIO_PROFILE_MAX_BYTES) {
        pthread_mutex_lock(&ctx->profile_lock);
        ctx->profile_file_present = true;
        ctx->profile_mtime_sec = ms;
        ctx->profile_mtime_nsec = mn;
        ctx->profile_ino = ino;
        ctx->profile_size = fsz;
        pthread_mutex_unlock(&ctx->profile_lock);
        if (__atomic_load_n(&ctx->bt_spat_lock_inited, __ATOMIC_ACQUIRE)) {
            pthread_mutex_lock(&ctx->bt_spat_lock);
            ctx->bt_spat_desired_enable = 0u;
            ctx->bt_spat_desired_ht = 0u;
            ctx->bt_spat_desired_spatial_dap_rc = -EINVAL;
            ctx->bt_spat_desired_gen++;
            ctx->bt_spat_last_rc = -EINVAL;
            ctx->bt_spat_need_retry = false;
            pthread_mutex_unlock(&ctx->bt_spat_lock);
        }
        bridge_diag_logf("audio_profile_conf reject oversized st_size=%lld max=%u",
                         (long long)fsz, (unsigned)XR_AUDIO_PROFILE_MAX_BYTES);
        return;
    }

    int fd = xr_open_reg_nofollow(path, O_RDONLY, 0);
    if (fd < 0) return;
    char buf[XR_AUDIO_PROFILE_MAX_BYTES + 2u];
    ssize_t nr = xr_read_small_fd(fd, buf, XR_AUDIO_PROFILE_MAX_BYTES + 1u);
    close(fd);
    if (nr <= 0) return;
    bool oversized = (nr > (ssize_t)XR_AUDIO_PROFILE_MAX_BYTES);
    bool has_nul = (memchr(buf, '\0', (size_t)(oversized ? XR_AUDIO_PROFILE_MAX_BYTES : nr)) != NULL);
    if (oversized || has_nul) {
        pthread_mutex_lock(&ctx->profile_lock);
        ctx->profile_file_present = true;
        ctx->profile_mtime_sec = ms;
        ctx->profile_mtime_nsec = mn;
        ctx->profile_ino = ino;
        ctx->profile_size = fsz;
        pthread_mutex_unlock(&ctx->profile_lock);
        if (__atomic_load_n(&ctx->bt_spat_lock_inited, __ATOMIC_ACQUIRE)) {
            pthread_mutex_lock(&ctx->bt_spat_lock);
            ctx->bt_spat_desired_enable = 0u;
            ctx->bt_spat_desired_ht = 0u;
            ctx->bt_spat_desired_spatial_dap_rc = -EINVAL;
            ctx->bt_spat_desired_gen++;
            ctx->bt_spat_last_rc = -EINVAL;
            ctx->bt_spat_need_retry = false;
            pthread_mutex_unlock(&ctx->bt_spat_lock);
        }
        bridge_diag_logf("audio_profile_conf reject nr=%zd oversized=%d has_nul=%d",
                         nr, oversized ? 1 : 0, has_nul ? 1 : 0);
        return;
    }
    buf[nr] = '\0';

    uint32_t next_bt_sp = 0u;
    uint32_t next_bt_ht = 0u;
    uint32_t next_bt_seq = 0u;
    int32_t bt_parse_rc = 0;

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
        uint32_t uv = 0u;
        if (strcmp(k, "speaker_full_power") == 0) {
            if (xr_parse_long_strict(v, &lv)) ctx->profile.speaker_full_power = (lv != 0l) ? 1u : 0u;
        } else if (strcmp(k, "outdoor_boost_200") == 0) {
            if (xr_parse_long_strict(v, &lv)) ctx->profile.outdoor_boost_200 = (lv != 0l) ? 1u : 0u;
        } else if (strcmp(k, "sound_mode") == 0) {
            if (strcmp(v, "spatial_dap") == 0 || strcmp(v, "1") == 0) {
                ctx->profile.sound_mode = DIJUN_SOUND_MODE_SPATIAL_DAP;
                if (ctx->profile.spatial_dap_dax3_profile == DIJUN_R4P10_DAX3_UI_OFF) {
                    ctx->profile.spatial_dap_dax3_profile = DIJUN_R4P10_DAX3_UI_DYNAMIC;
                }
            } else {
                ctx->profile.sound_mode = DIJUN_SOUND_MODE_ORIGINAL;
                ctx->profile.spatial_dap_dax3_profile = DIJUN_R4P10_DAX3_UI_OFF;
            }
        } else if (strcmp(k, DIJUN_R4P10_AUDIO_KEY_SPATIAL_DAP_PROFILE) == 0) {
            uint32_t ui_prof = DIJUN_R4P10_DAX3_UI_COUNT;
            if (xr_parse_long_strict(v, &lv) && lv >= 0l && lv < (long)DIJUN_R4P10_DAX3_UI_COUNT) {
                ui_prof = (uint32_t)lv;
            } else if (strcmp(v, "off") == 0 || strcmp(v, "OFF") == 0) {
                ui_prof = DIJUN_R4P10_DAX3_UI_OFF;
            } else if (strcmp(v, "dynamic") == 0 || strcmp(v, "DYNAMIC") == 0) {
                ui_prof = DIJUN_R4P10_DAX3_UI_DYNAMIC;
            } else if (strcmp(v, "movie") == 0 || strcmp(v, "MOVIE") == 0) {
                ui_prof = DIJUN_R4P10_DAX3_UI_MOVIE;
            } else if (strcmp(v, "music") == 0 || strcmp(v, "MUSIC") == 0) {
                ui_prof = DIJUN_R4P10_DAX3_UI_MUSIC;
            } else if (strcmp(v, "voice") == 0 || strcmp(v, "VOICE") == 0) {
                ui_prof = DIJUN_R4P10_DAX3_UI_VOICE;
            }
            if (ui_prof < DIJUN_R4P10_DAX3_UI_COUNT) {
                ctx->profile.spatial_dap_dax3_profile = ui_prof;
                ctx->profile.sound_mode = dijun_r4p10_dax3_ui_is_enabled(ui_prof)
                                              ? DIJUN_SOUND_MODE_SPATIAL_DAP
                                              : DIJUN_SOUND_MODE_ORIGINAL;
            }
        } else if (strcmp(k, DIJUN_R4P10_AUDIO_KEY_BT_SPATIAL_ENABLE) == 0) {
            if (xr_parse_u32_strict(v, &uv) && uv <= 1u) {
                next_bt_sp = uv;
            } else {
                bt_parse_rc = -EINVAL;
            }
        } else if (strcmp(k, DIJUN_R4P10_AUDIO_KEY_BT_HEAD_TRACKER_ENABLE) == 0) {
            if (xr_parse_u32_strict(v, &uv) && uv <= 1u) {
                next_bt_ht = uv;
            } else {
                bt_parse_rc = -EINVAL;
            }
        } else if (strcmp(k, DIJUN_R4P10_AUDIO_KEY_BT_HT_RECENTER_SEQ) == 0) {
            if (xr_parse_u32_strict(v, &uv)) {
                next_bt_seq = uv;
            } else {
                bt_parse_rc = -EINVAL;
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
        } else if (strcmp(k, "audio_seed_version") == 0) {
            if (xr_parse_long_strict(v, &lv) && lv >= 0l && lv <= 100000l) {
                ctx->audio_seed_version = (uint32_t)lv;
            }
        }
    }
    uint32_t smode = ctx->profile.sound_mode;
    uint32_t ui_prof = ctx->profile.spatial_dap_dax3_profile;
    ctx->profile_file_present = true;
    ctx->profile_mtime_sec = ms;
    ctx->profile_mtime_nsec = mn;
    ctx->profile_ino = ino;
    ctx->profile_size = fsz;
    xr_audio_compute_speaker_hw_gains_locked(ctx);
    pthread_mutex_unlock(&ctx->profile_lock);

    /* Contract B Fail-Closed invariant: bt_head_tracker_enable MUST be 0 when spatial is 0 */
    if (next_bt_sp == 0u || bt_parse_rc != 0) {
        next_bt_ht = 0u;
    }
    if (bt_parse_rc != 0) {
        next_bt_sp = 0u;
    }

    int32_t dsp_prof = dijun_r4p10_dax3_ui_to_dsp(ui_prof);
    int spatial_dap_rc = 0;
    if (smode == DIJUN_SOUND_MODE_SPATIAL_DAP && dsp_prof >= 0) {
        spatial_dap_rc = xr_spatial_dap_set_profile(&ctx->spatial_dap, (uint32_t)dsp_prof);
    }
    int mode_rc = xr_spatial_dap_set_mode(&ctx->spatial_dap, smode);
    if (spatial_dap_rc == 0) spatial_dap_rc = mode_rc;

    int32_t eff_spatial_dap_rc = (bt_parse_rc != 0) ? bt_parse_rc : spatial_dap_rc;

    char spat_sock_def[256], ht_sock_def[256], ack_path_def[256];
    xr_audio_resolve_bt_sock_path("DIJUN_SPATIALIZER_SOCK_PATH", NULL,
                                  "spatializer.v1", XR_SPAT_SOCK_DEFAULT,
                                  spat_sock_def, sizeof(spat_sock_def));
    xr_audio_resolve_bt_sock_path("DIJUN_HT_SOCK_PATH", NULL,
                                  "headtracker.v1", XR_HT_SOCK_DEFAULT,
                                  ht_sock_def, sizeof(ht_sock_def));
    ack_path_def[0] = '\0';
    (void)xr_audio_resolve_ack_path(ctx, path, ack_path_def, sizeof(ack_path_def));

    if (!__atomic_load_n(&ctx->bt_spat_lock_inited, __ATOMIC_ACQUIRE)) {
        return;
    }

    bool do_sync_now = false;
    struct xr_bt_spat_sync_snap sync_snap;
    memset(&sync_snap, 0, sizeof(sync_snap));

    pthread_mutex_lock(&ctx->bt_spat_lock);
    ctx->bt_spat_has_profile_keys = true;
    ctx->bt_spat_desired_enable = next_bt_sp;
    ctx->bt_spat_desired_ht = next_bt_ht;
    ctx->bt_spat_desired_recenter_seq = next_bt_seq;
    ctx->bt_spat_desired_dax3_ui = ui_prof;
    ctx->bt_spat_desired_spatial_dap_rc = eff_spatial_dap_rc;
    ctx->bt_spat_desired_gen++;
    ctx->bt_spat_retry_count = 0u;
    ctx->bt_spat_need_retry = false;
    snprintf(ctx->bt_prof_path_snapshot, sizeof(ctx->bt_prof_path_snapshot), "%s", path);
    const char *env_sp_sock = getenv("DIJUN_SPATIALIZER_SOCK_PATH");
    if ((env_sp_sock && env_sp_sock[0] != '\0') || ctx->bt_spat_sock_path[0] == '\0') {
        snprintf(ctx->bt_spat_sock_path, sizeof(ctx->bt_spat_sock_path), "%s", spat_sock_def);
    }
    const char *env_ht_sock = getenv("DIJUN_HT_SOCK_PATH");
    if ((env_ht_sock && env_ht_sock[0] != '\0') || ctx->bt_ht_sock_path[0] == '\0') {
        snprintf(ctx->bt_ht_sock_path, sizeof(ctx->bt_ht_sock_path), "%s", ht_sock_def);
    }
    if (ack_path_def[0] != '\0') {
        snprintf(ctx->bt_ack_path_override, sizeof(ctx->bt_ack_path_override), "%s", ack_path_def);
    }

    if (ctx->initialized && !ctx->bt_spat_stop) {
        if (ctx->bt_spat_async_enabled) {
            ctx->bt_spat_dirty = true;
            if (!ctx->bt_spat_worker_started) {
                if (pthread_create(&ctx->bt_spat_tid, NULL, xr_audio_bt_spat_worker_fn, ctx) == 0) {
                    ctx->bt_spat_worker_started = true;
                }
            }
            if (ctx->bt_spat_worker_started) {
                pthread_cond_signal(&ctx->bt_spat_cv);
            }
        } else if (allow_sync_io) {
            xr_audio_bt_spat_fill_snap_locked(ctx, &sync_snap);
            do_sync_now = true;
        }
    }
    pthread_mutex_unlock(&ctx->bt_spat_lock);

    if (do_sync_now) {
        uint32_t new_sp = sync_snap.prev_applied_sp;
        uint32_t new_ht = sync_snap.prev_applied_ht;
        uint32_t new_seq = sync_snap.prev_applied_seq;
        bool wrote_ack = false;
        bool retryable = false;
        int arc = xr_audio_bt_spat_apply_once(ctx, &sync_snap, &new_sp, &new_ht, &new_seq,
                                              &wrote_ack, &retryable);
        pthread_mutex_lock(&ctx->bt_spat_lock);
        ctx->bt_spat_applied_enable = new_sp;
        ctx->bt_spat_applied_ht = new_ht;
        ctx->bt_spat_applied_recenter_seq = new_seq;
        ctx->bt_spat_last_rc = arc;
        ctx->bt_spat_last_try_ms = br_mono_ms();
        if (arc == 0) {
            ctx->bt_spat_applied_dax3_ui = sync_snap.dax3_ui;
            ctx->bt_spat_applied_gen = sync_snap.gen;
            ctx->bt_spat_need_retry = false;
            ctx->bt_spat_retry_count = 0u;
            if (wrote_ack) ctx->bt_spat_ack_written_once = true;
        } else {
            ctx->bt_spat_need_retry = retryable;
        }
        pthread_mutex_unlock(&ctx->bt_spat_lock);
    }
}

void xr_audio_reload_profile_conf(struct xr_audio_ctx *ctx, bool force) {
    xr_audio_reload_profile_conf_ex(ctx, force, true);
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

    /* R3.5.7-C (3a): Snapshot cached USB DAC state under profile_lock instead of re-probing
     * /proc/asound inside stream_lock; cuts RenderFrame switch stalls and prevents a lagging
     * /proc/asound/cards entry from clobbering usb_dac_connected=0 during inline unplug fallback. */
    struct dijun_usb_dac_state_resp dac;
    memset(&dac, 0, sizeof(dac));
    dac.card_idx = -1;
    pthread_mutex_lock(&ctx->profile_lock);
    dac.connected          = ctx->usb_dac_caps.connected ? 1u : 0u;
    dac.card_idx           = ctx->usb_dac_caps.card_idx;
    dac.bit_perfect_active = ctx->active_dac_plan.bit_perfect ? 1u : 0u;
    dac.active_rate_hz     = ctx->active_dac_plan.bit_perfect ? ctx->active_dac_plan.rate_hz : 0u;
    dac.active_bits        = ctx->active_dac_plan.bit_perfect ? ctx->active_dac_plan.bit_width : 0u;
    dac.dop_dsd_active     = ctx->active_dac_plan.bit_perfect ? ctx->active_dac_plan.dop_dsd_rate : 0u;
    snprintf(dac.card_name, sizeof(dac.card_name), "%s", ctx->usb_dac_caps.card_name);
    pthread_mutex_unlock(&ctx->profile_lock);

    char csdsp_preset[64];
    xr_audio_read_csdsp_preset_tag(csdsp_preset, sizeof(csdsp_preset));

    char out[2048];
    uint32_t cur_cm = __atomic_load_n(&ctx->call_mode, __ATOMIC_ACQUIRE);
    struct dijun_audio_spatial_mutex_cfg sm;
    xr_audio_get_spatial_mutex(ctx, &sm);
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
                     "cal_ambient_set=%u\n"
                     "calr_valid=%u\n"
                     "b_amp_gain=%u\n"
                     "t_amp_gain=%u\n"
                     "b_dig_vol=%u\n"
                     "t_dig_vol=%u\n"
                     "outdoor_boost_200=%u\n"
                     "sound_mode=%s\n"
                     "spatial_dap_dax3_profile=%u\n"
                     "spatial_dap_engine=%u\n"
                     "dax3_spatial_bypass=%u\n"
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
                     "usb_dac_dop_dsd=%u\n"
                     "usb_inline_fallbacks=%llu\n"
                     "backend_rev=%s\n",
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
                     __atomic_load_n(&ctx->cal_ambient_set, __ATOMIC_ACQUIRE) ? 1u : 0u,
                     p.calr_valid,
                     p.active_b_amp_gain,
                     p.active_t_amp_gain,
                     p.active_b_dig_vol,
                     p.active_t_dig_vol,
                     p.outdoor_boost_200,
                     (p.sound_mode == DIJUN_SOUND_MODE_SPATIAL_DAP) ? "spatial_dap" : "original",
                     p.spatial_dap_dax3_profile,
                     p.spatial_dap_engine_state,
                     sm.dax3_spatial_bypass,
                     p.auto_rotate_lr,
                     p.rotation_deg,
                     p.lr_swapped_active,
                     cur_cm,
                     __atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE),
                     __atomic_load_n(&ctx->active_in_route, __ATOMIC_ACQUIRE),
                     dac.connected,
                     dac.card_idx,
                     dac.card_name[0] ? dac.card_name : "none",
                     dac.bit_perfect_active,
                     dac.active_rate_hz,
                     dac.active_bits,
                     dac.dop_dsd_active,
                     (unsigned long long)__atomic_load_n(&ctx->stat_usb_inline_fallbacks, __ATOMIC_RELAXED),
                     XR_AUDIO_BACKEND_REV);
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
    pthread_mutex_init(&ctx->stream_lock, NULL);
    pthread_cond_init(&ctx->cap_inflight_cv, NULL);
    {
        pthread_condattr_t rattr;
        if (pthread_condattr_init(&rattr) == 0) {
            (void)pthread_condattr_setclock(&rattr, CLOCK_MONOTONIC);
            pthread_cond_init(&ctx->render_inflight_cv, &rattr);
            pthread_condattr_destroy(&rattr);
        } else {
            pthread_cond_init(&ctx->render_inflight_cv, NULL);
        }
    }
    pthread_mutex_init(&ctx->profile_lock, NULL);
    pthread_mutex_init(&ctx->cap_hw_lock, NULL);
    pthread_mutex_init(&ctx->card0_mixer_lock, NULL);
    pthread_mutex_init(&ctx->bndk_lock, NULL);
    pthread_cond_init(&ctx->bndk_cv, NULL);
    pthread_cond_init(&ctx->bndk_idle_cv, NULL);
    if (pthread_mutex_init(&ctx->bt_spat_lock, NULL) == 0) {
        if (pthread_cond_init(&ctx->bt_spat_cv, NULL) == 0) {
            __atomic_store_n(&ctx->bt_spat_lock_inited, true, __ATOMIC_RELEASE);
        } else {
            pthread_mutex_destroy(&ctx->bt_spat_lock);
        }
    }
    for (size_t i = 0u; i < XR_MAX_AUDIO_STREAMS; i++) {
        ctx->streams[i].shm_fd = -1;
        ctx->streams[i].evt_fd = -1;
        ctx->streams[i].usb_dac_fd = -1;
        ctx->streams[i].usb_adc_fd = -1;
        ctx->streams[i].render_io_usb_fd = -1;
    }

    ctx->mock_mode = mock_mode;
    __atomic_store_n(&ctx->active_out_route, DIJUN_AUDIO_ROUTE_SPEAKER, __ATOMIC_RELEASE);
    __atomic_store_n(&ctx->active_in_route, DIJUN_AUDIO_ROUTE_BUILTIN_MIC, __ATOMIC_RELEASE);
    __atomic_store_n(&ctx->call_mode, DIJUN_AUDIO_MODE_NORMAL, __ATOMIC_RELEASE);
    ctx->voice_vol_q20 = 800000u;
    ctx->next_stream_id = 1u;
    ctx->in_ctl_force_resync = true;
    ctx->dp_bit_exact_lpcm = true;
    ctx->dp_edid_max_rate_hz = 192000u;
    ctx->dp_edid_max_ch = XR_AUDIO_DP_MAX_CH;
    ctx->dp_edid_max_bits = 24u;
    ctx->usb_dac_caps.card_idx = -1;
    ctx->usb_mixer_logged_card = -1;
    snprintf(ctx->loaded_route_xml, sizeof(ctx->loaded_route_xml), "none");

    /* Post-W48 / R4-A2 safe full-power defaults */
    ctx->profile.speaker_full_power   = 1u;
    ctx->profile.outdoor_boost_200    = 0u;
    ctx->profile.sound_mode           = DIJUN_SOUND_MODE_ORIGINAL;
    ctx->profile.auto_rotate_lr       = 1u;
    ctx->profile.rotation_deg         = 0u;
    ctx->profile.usb_dac_bit_perfect  = 1u;
    ctx->profile.usb_dac_dop_dsd      = 1u;
    ctx->profile.headset_mute_ramp_ms = XR_AUDIO_POP_GUARD_FADE_MS;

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
            ctx->fn_pcm_state     = dlsym(ctx->dl_tinyalsa, "pcm_state");
            ctx->fn_pcm_start     = dlsym(ctx->dl_tinyalsa, "pcm_start");
            ctx->fn_pcm_stop      = dlsym(ctx->dl_tinyalsa, "pcm_stop");
            ctx->fn_pcm_wait      = dlsym(ctx->dl_tinyalsa, "pcm_wait");
            ctx->fn_mixer_open    = dlsym(ctx->dl_tinyalsa, "mixer_open");
            ctx->fn_mixer_close   = dlsym(ctx->dl_tinyalsa, "mixer_close");
            ctx->fn_mixer_get_ctl_by_name = dlsym(ctx->dl_tinyalsa, "mixer_get_ctl_by_name");
            ctx->fn_mixer_get_num_ctls    = dlsym(ctx->dl_tinyalsa, "mixer_get_num_ctls");
            ctx->fn_mixer_get_ctl         = dlsym(ctx->dl_tinyalsa, "mixer_get_ctl");
            ctx->fn_mixer_ctl_get_name    = dlsym(ctx->dl_tinyalsa, "mixer_ctl_get_name");
            ctx->fn_mixer_ctl_get_type    = dlsym(ctx->dl_tinyalsa, "mixer_ctl_get_type");
            ctx->fn_mixer_ctl_get_num_values = dlsym(ctx->dl_tinyalsa, "mixer_ctl_get_num_values");
            ctx->fn_mixer_ctl_get_range_min  = dlsym(ctx->dl_tinyalsa, "mixer_ctl_get_range_min");
            ctx->fn_mixer_ctl_get_range_max  = dlsym(ctx->dl_tinyalsa, "mixer_ctl_get_range_max");
            ctx->fn_mixer_ctl_set_percent    = dlsym(ctx->dl_tinyalsa, "mixer_ctl_set_percent");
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
    {
        const char *env_prof = getenv("DIJUN_AUDIO_PROFILE_CONF");
        const char *env_fx   = getenv("DIJUN_AUDIO_EFFECTS_CONF");
        const char *env_mk   = getenv("DIJUN_AUDIO_SEED_VERSION_PATH");
        bool has_env_override = (env_prof && env_prof[0]) || (env_fx && env_fx[0]);
        if (!mock_mode || has_env_override) {
            const char *prof_p = (env_prof && env_prof[0]) ? env_prof : XR_AUDIO_PROFILE_CONF_DEFAULT;
            char fx_sib[512], mk_sib[512];
            const char *fx_p = (env_fx && env_fx[0]) ? env_fx : NULL;
            const char *mk_p = (env_mk && env_mk[0]) ? env_mk : NULL;
            if (!fx_p) {
                if (env_prof && env_prof[0]) {
                    xr_audio_build_sibling_path(prof_p, "audio_effects.conf", fx_sib, sizeof(fx_sib));
                    fx_p = fx_sib;
                } else {
                    fx_p = XR_AUDIO_EFFECTS_CONF_DEFAULT;
                }
            }
            if (!mk_p) {
                if (env_prof && env_prof[0]) {
                    xr_audio_build_sibling_path(prof_p, "audio_seed.version", mk_sib, sizeof(mk_sib));
                    mk_p = mk_sib;
                } else if (env_fx && env_fx[0]) {
                    xr_audio_build_sibling_path(fx_p, "audio_seed.version", mk_sib, sizeof(mk_sib));
                    mk_p = mk_sib;
                } else {
                    mk_p = XR_AUDIO_SEED_VERSION_DEFAULT;
                }
            }
            (void)xr_audio_migrate_legacy_confs_once(prof_p, fx_p, mk_p);
        }
    }
    xr_audio_reload_profile_conf(ctx, true);
    xr_audio_compute_speaker_hw_gains(ctx);

    const char *dac_root = getenv("DIJUN_USB_DAC_SYSROOT");
    if (!mock_mode || (dac_root && dac_root[0] != '\0')) {
        (void)xr_usb_dac_probe_caps(dac_root, &ctx->usb_dac_caps);
    }

    (void)xr_btaudio_offload_init(&ctx->bt_offload, mock_mode);
    (void)xr_btaudio_lhdcv5_init(&ctx->bt_lhdcv5, mock_mode);
    __atomic_store_n(&ctx->initialized, true, __ATOMIC_RELEASE);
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

static int xr_audio_close_stream_locked(struct xr_audio_ctx *ctx, uint32_t stream_id);
static inline bool xr_audio_is_dsd_stream(const struct xr_audio_stream *s);
static inline void xr_audio_render_bump_epoch_locked(struct xr_audio_stream *s);
static uint32_t xr_audio_pop_guard_preroll_ms_for_route(uint32_t route_id);
static void xr_audio_pop_guard_reset_spatial_dap_locked(struct xr_audio_ctx *ctx, uint32_t sr);
static void xr_audio_arm_pop_guard_locked(struct xr_audio_ctx *ctx, struct xr_audio_stream *s,
                                          uint32_t preroll_ms, uint32_t target_route,
                                          bool reset_spatial_dap);
static uint32_t xr_audio_emit_pop_guard_preroll_ex(struct xr_audio_ctx *ctx,
                                                   struct xr_audio_stream *s,
                                                   bool allow_unlock);
static uint32_t xr_audio_emit_pop_guard_preroll_locked(struct xr_audio_ctx *ctx,
                                                       struct xr_audio_stream *s);
static int xr_audio_open_usb_with_mixer_locked(struct xr_audio_ctx *ctx,
                                               const struct xr_usb_dac_caps *caps,
                                               struct xr_usb_dac_hw_plan *plan,
                                               bool bit_perfect,
                                               const struct xr_audio_stream *exclude_stream,
                                               void **out_pcm, int *out_fd,
                                               uint32_t *out_silence_frames);

void xr_audio_deinit(struct xr_audio_ctx *ctx) {
    if (!ctx || !__atomic_load_n(&ctx->initialized, __ATOMIC_ACQUIRE)) return;
#if defined(DIJUN_DEV_TAP) && (DIJUN_DEV_TAP != 0)
    uniodeck_audio_tap_shutdown();
#endif
    xr_audio_stop_bt_spat_worker(ctx);
    xr_bndk_stop_and_join(ctx);
    xr_audio_reset_dsp_reprobe_state(ctx, true);
    pthread_mutex_lock(&ctx->stream_lock);
    for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
        if (ctx->streams[i].in_use) {
            (void)xr_audio_close_stream_locked(ctx, ctx->streams[i].stream_id);
        }
    }
    pthread_mutex_unlock(&ctx->stream_lock);
    if (ctx->incall_tx_pcm && ctx->fn_pcm_close) {
        ctx->fn_pcm_close(ctx->incall_tx_pcm);
        ctx->incall_tx_pcm = NULL;
    }
    if (ctx->incall_rx_pcm && ctx->fn_pcm_close) {
        ctx->fn_pcm_close(ctx->incall_rx_pcm);
        ctx->incall_rx_pcm = NULL;
    }
    if (__atomic_load_n(&ctx->aidl_incall_active, __ATOMIC_ACQUIRE) || ctx->bndk_worker_in_call) {
        (void)xr_bndk_call_switch_mode(ctx, DIJUN_AUDIO_MODE_NORMAL);
        (void)xr_bndk_call_reset_patch(ctx);
        __atomic_store_n(&ctx->aidl_incall_active, false, __ATOMIC_RELEASE);
        __atomic_store_n(&ctx->bndk_incall_pending, false, __ATOMIC_RELEASE);
        ctx->bndk_worker_in_call = false;
        ctx->bndk_worker_patch_active = false;
    }
    xr_bndk_call_release(ctx);
    xr_btaudio_offload_deinit(&ctx->bt_offload, ctx);
    xr_btaudio_lhdcv5_deinit(&ctx->bt_lhdcv5);
    xr_spatial_dap_deinit(&ctx->spatial_dap);
    xr_card0_mixer_close_cached(ctx);
    if (ctx->ar_handle && ctx->fn_ar_free) {
        ctx->fn_ar_free(ctx->ar_handle);
        ctx->ar_handle = NULL;
    }
    if (ctx->dl_audioroute) { dlclose(ctx->dl_audioroute); ctx->dl_audioroute = NULL; }
    if (ctx->dl_tinyalsa)   { dlclose(ctx->dl_tinyalsa);   ctx->dl_tinyalsa = NULL; }
    if (ctx->dl_crussp)     { dlclose(ctx->dl_crussp);     ctx->dl_crussp = NULL; }
    if (ctx->dl_binder_ndk) { dlclose(ctx->dl_binder_ndk); ctx->dl_binder_ndk = NULL; }
    __atomic_store_n(&ctx->initialized, false, __ATOMIC_RELEASE);
    if (__atomic_exchange_n(&ctx->bt_spat_lock_inited, false, __ATOMIC_ACQ_REL)) {
        pthread_cond_destroy(&ctx->bt_spat_cv);
        pthread_mutex_destroy(&ctx->bt_spat_lock);
    }
    pthread_cond_destroy(&ctx->bndk_idle_cv);
    pthread_cond_destroy(&ctx->bndk_cv);
    pthread_mutex_destroy(&ctx->bndk_lock);
    pthread_mutex_destroy(&ctx->card0_mixer_lock);
    pthread_mutex_destroy(&ctx->cap_hw_lock);
    pthread_mutex_destroy(&ctx->profile_lock);
    pthread_cond_destroy(&ctx->render_inflight_cv);
    pthread_cond_destroy(&ctx->cap_inflight_cv);
    pthread_mutex_destroy(&ctx->stream_lock);
}

void xr_audio_get_status(struct xr_audio_ctx *ctx, struct dijun_audio_status_resp *out) {
    memset(out, 0, sizeof(*out));
    if (!ctx || !ctx->initialized) return;
    pthread_mutex_lock(&ctx->stream_lock);
    refresh_smartpa_status(ctx);
    out->backend_ready = 1u;
    out->smartpa_protected = ctx->smartpa_protected ? 1u : 0u;
    out->capture_ready = 1u;
    out->call_mode = __atomic_load_n(&ctx->call_mode, __ATOMIC_ACQUIRE);
    out->active_out_route = __atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE);
    out->active_in_route = __atomic_load_n(&ctx->active_in_route, __ATOMIC_ACQUIRE);
    out->fk_incall_active = xr_audio_is_fk_incall(ctx) ? 1u : 0u;
    out->mic_muted = __atomic_load_n(&ctx->mic_muted, __ATOMIC_ACQUIRE) ? 1u : 0u;
    pthread_mutex_unlock(&ctx->stream_lock);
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

/* b000030 T3: Synchronize SMARTPA_OK / LIMITER_12DB stream flags from live smartpa_protected
 * + calr_valid state so pcm_open diagnostics and ring/resp stream_flags never lag behind
 * sync_alsa_out_controls() activation. */
static inline void xr_audio_sync_smartpa_flags(const struct xr_audio_ctx *ctx,
                                               bool is_capture,
                                               bool bit_perfect,
                                               bool dp_bit_exact,
                                               uint32_t *flags) {
    if (!ctx || !flags) return;
    *flags &= ~(DIJUN_AUDIO_FLAG_SMARTPA_OK | DIJUN_AUDIO_FLAG_LIMITER_12DB);
    if (ctx->smartpa_protected && __atomic_load_n(&ctx->calr_valid, __ATOMIC_ACQUIRE)) {
        *flags |= DIJUN_AUDIO_FLAG_SMARTPA_OK;
    } else if (!is_capture && !bit_perfect && !dp_bit_exact) {
        *flags |= DIJUN_AUDIO_FLAG_LIMITER_12DB;
    }
}

static int xr_audio_open_stream_locked(struct xr_audio_ctx *ctx, bool is_capture,
                                       const struct dijun_audio_open_req *req,
                                       struct dijun_audio_open_resp *resp,
                                       int *out_dup_shm_fd, int *out_dup_evt_fd) {
    if (!ctx || !ctx->initialized || !req || !resp || !out_dup_shm_fd || !out_dup_evt_fd)
        return -EINVAL;

    uint32_t req_route = (!is_capture && req->initial_route >= 1u && req->initial_route < 100u)
                             ? req->initial_route
                             : __atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE);
    bool explicit_non_usb_out = (!is_capture && req->initial_route >= 1u && req->initial_route < 100u &&
                                 req->initial_route != DIJUN_AUDIO_ROUTE_USB_HEADSET);
    bool want_native_dsd = (!is_capture) && (!explicit_non_usb_out) &&
                           ((req->stream_flags & DIJUN_AUDIO_FLAG_USB_NATIVE_DSD) != 0u);
    /* R3.5.7-C: One-shot Ring 3 recovery reopen flag (never echoed in ring/resp stream_flags). */
    bool want_pop_guard = (!is_capture) && (!want_native_dsd) &&
                          ((req->stream_flags & DIJUN_AUDIO_FLAG_POP_GUARD_REOPEN) != 0u);
    /* GAP-L3-P0-3: Decouple external USB audio card1+ selection (want_usb_card) from
     * Bit-Perfect passthrough (want_usb_bp). Because card0 USB ADSP is stubbed
     * (xring_usb_adsp_stub.ko), USB_HEADSET route MUST always open external card1+
     * even when profile.usb_dac_bit_perfect == 0 (48k/44.1k S16_LE standard pipeline). */
    bool want_usb_card = (!is_capture) && (!explicit_non_usb_out) &&
                         (want_native_dsd ||
                          (req->stream_flags & DIJUN_AUDIO_FLAG_USB_BIT_PERFECT) != 0u ||
                          req_route == DIJUN_AUDIO_ROUTE_USB_HEADSET);
    bool want_dp_be = (!is_capture) && (req_route == DIJUN_AUDIO_ROUTE_DP_AUX) &&
                      ((req->stream_flags & DIJUN_AUDIO_FLAG_DP_BIT_EXACT) != 0u);

    bool is_incall_rec = is_capture && ((req->stream_flags & DIJUN_AUDIO_FLAG_INCALL_REC) != 0u);
    /* BUG-AUD-1D/1E: Accept 8k..384k on ALL render routes (plus 705600Hz ONLY for explicit
     * Native DSD512 over external USB DAC).
     * MOD10 10.2: Allow 1..4 mic channels on regular capture.
     * MOD11-W5: Allow 1..8 channels on DP-1 MI2S0 bit-exact render streams. */
    bool ch_ok = is_capture
                     ? (is_incall_rec ? (req->channels == 1u || req->channels == 2u)
                                      : (req->channels >= 1u && req->channels <= XR_AUDIO_CAP_MAX_CH))
                     : (want_dp_be ? (req->channels >= 1u && req->channels <= XR_AUDIO_DP_MAX_CH)
                                   : (req->channels == 1u || req->channels == 2u));
    uint32_t req_bits = (req->bit_width == 0u) ? 16u : req->bit_width;
    if (req_bits != 16u && req_bits != 24u && req_bits != 32u) {
        return -ENOTSUP;
    }

    bool want_usb_dop_705k = want_usb_card && !want_native_dsd &&
                             ((req->stream_flags & DIJUN_AUDIO_FLAG_USB_DOP_DSD) != 0u) &&
                             (req->channels == 2u) && (req_bits >= 24u) &&
                             (req->sample_rate == 705600u);
    bool rate_ok = xr_audio_rate_supported(req->sample_rate, !is_capture) ||
                   (want_native_dsd && req->sample_rate == 705600u) ||
                   want_usb_dop_705k;
    if (!rate_ok || !ch_ok) {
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

    if (!is_capture) {
        refresh_smartpa_status(ctx);
        xr_audio_reload_profile_conf_ex(ctx, false, false);
    }

    /* Probe external USB DAC/headset card1+ whenever routed to USB_HEADSET or Bit-Perfect/Native-DSD */
    bool use_usb_dac_card = false;
    bool bit_perfect = false;
    struct xr_usb_dac_hw_plan dac_plan;
    memset(&dac_plan, 0, sizeof(dac_plan));
    dac_plan.card_idx = -1;

    if (want_usb_card) {
        const char *dac_root = getenv("DIJUN_USB_DAC_SYSROOT");
        struct xr_usb_dac_caps caps;
        memset(&caps, 0, sizeof(caps));
        caps.card_idx = -1;
        if (xr_usb_dac_probe_caps(dac_root, &caps) == 0 && caps.connected && caps.card_idx >= 1) {
            pthread_mutex_lock(&ctx->profile_lock);
            ctx->usb_dac_caps = caps;
            bool want_usb_bp = ((req->stream_flags & DIJUN_AUDIO_FLAG_USB_BIT_PERFECT) != 0u) ||
                               (ctx->profile.usb_dac_bit_perfect != 0u);
            bool dop_en = (ctx->profile.usb_dac_dop_dsd != 0u) ||
                          ((req->stream_flags & DIJUN_AUDIO_FLAG_USB_DOP_DSD) != 0u);
            pthread_mutex_unlock(&ctx->profile_lock);
            if (want_native_dsd) {
                int nd_rc = xr_usb_dac_plan_native_dsd_hw_params(&caps, req->sample_rate,
                                                                 req->channels, req_bits, &dac_plan);
                if (nd_rc != 0) {
                    /* Fail-closed: NEVER silently feed raw Native DSD bytes into a PCM pipe */
                    return nd_rc;
                }
                use_usb_dac_card = true;
                bit_perfect = true;
            } else if (xr_usb_dac_plan_hw_params(&caps, req->sample_rate, req->channels, req_bits,
                                                 want_usb_bp, dop_en, &dac_plan) == 0 &&
                       dac_plan.card_idx >= 1) {
                use_usb_dac_card = true;
                bit_perfect = dac_plan.bit_perfect;
            }
        } else if (want_native_dsd) {
            return -ENODEV;
        }
    }
    if (!is_capture && req->sample_rate == 705600u &&
        (!use_usb_dac_card ||
         (!want_native_dsd &&
          (!bit_perfect || dac_plan.rate_hz != 705600u ||
           dac_plan.dop_dsd_rate != 256u || dac_plan.bit_width < 24u || req->channels != 2u)))) {
        /* Fail-closed: never demote 705.6 kHz DoP DSD256 onto card0 or wrong USB rate/format */
        return -ENOTSUP;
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

    /* P1-2 (R2): Never open card0 with silent "usb headset" (route=5) when USB DAC is absent
     * on real hardware (mock_mode==false) — immediately demote to EARPIECE (in-call) or SPEAKER
     * so SmartPA CS35L43 & mixer paths initialize cleanly instead of producing silent card0! */
    uint32_t cm = __atomic_load_n(&ctx->call_mode, __ATOMIC_ACQUIRE);
    if (!is_capture && !use_usb_dac_card && !ctx->mock_mode &&
        req_route == DIJUN_AUDIO_ROUTE_USB_HEADSET) {
        bool in_call_open = (cm == DIJUN_AUDIO_MODE_IN_CALL ||
                             cm == DIJUN_AUDIO_MODE_IN_COMMUNICATION ||
                             xr_audio_is_fk_incall(ctx));
        req_route = in_call_open ? DIJUN_AUDIO_ROUTE_EARPIECE : DIJUN_AUDIO_ROUTE_SPEAKER;
    }

    bool is_dp_out = (!is_capture) && (req_route == DIJUN_AUDIO_ROUTE_DP_AUX) && (!use_usb_dac_card);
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
    bool usb_pathb_wide = (use_usb_dac_card && !bit_perfect &&
                           req_bits >= 24u && dac_plan.bit_width >= 24u);
    /* VDI writes left-aligned S32_LE for every 4-byte/sample SHM ring (bytes_per_frame = ch*4).
     * Never tag a 4-byte ring (PATH A Bit-Perfect or PATH B) as right-aligned S24_LE, or MSB bits
     * get masked off; PATH A converts left-aligned S32_LE -> right-aligned S24_LE (>>8) before write. */
    uint32_t eff_bits = bit_perfect
                            ? ((dac_plan.alsa_fmt == DIJUN_ALSA_FMT_S24_LE) ? 32u : dac_plan.bit_width)
                            : (usb_pathb_wide
                                   ? ((dac_plan.alsa_fmt == DIJUN_ALSA_FMT_S24_LE) ? 32u : dac_plan.bit_width)
                                   : (dp_bit_exact
                                          ? ((dp_be_fmt == TINYALSA_PCM_FORMAT_S32)
                                                 ? 32u
                                                 : ((dp_be_fmt == TINYALSA_PCM_FORMAT_S24_3LE) ? 24u : 16u))
                                          : ((is_capture && !is_incall_rec) ? req_bits : 16u)));
    uint32_t bpf = (bit_perfect || usb_pathb_wide)
                       ? dac_plan.bytes_per_frame
                       : (eff_ch * (eff_bits / 8u));
    uint32_t usb_ring_fmt_planned =
        bit_perfect
            ? ((dac_plan.alsa_fmt == DIJUN_ALSA_FMT_S24_LE) ? DIJUN_ALSA_FMT_S32_LE : dac_plan.alsa_fmt)
            : (usb_pathb_wide
                   ? ((dac_plan.alsa_fmt == DIJUN_ALSA_FMT_S24_LE) ? DIJUN_ALSA_FMT_S32_LE : dac_plan.alsa_fmt)
                   : DIJUN_ALSA_FMT_S16_LE);
    /* BUG-AUD-1D: On non-USB/non-DP card0 XR_media1/XR_ull, Hi-Res >48kHz runs hardware at 48000 Hz.
     * MOD11-W5: On DP-1 MI2S0, hardware rate ALWAYS tracks negotiated dp_be_rate (exact match in bit-exact
     * mode, or clean SRC target in stereo fallback mode). */
    uint32_t hw_rate = use_usb_dac_card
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
        if (want_native_dsd) {
            flags |= DIJUN_AUDIO_FLAG_USB_NATIVE_DSD;
        } else if (dac_plan.dop_dsd_rate != 0u) {
            flags |= DIJUN_AUDIO_FLAG_USB_DOP_DSD;
        }
    }
    if (dp_bit_exact) {
        flags |= DIJUN_AUDIO_FLAG_DP_BIT_EXACT;
    }
    if ((req->stream_flags & DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP) != 0u) {
        flags |= DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP;
    }
    xr_audio_sync_smartpa_flags(ctx, is_capture, bit_perfect, dp_bit_exact, &flags);

    uint32_t saved_out_route = __atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE);
    uint32_t fe_cands[XR_AUDIO_PLAYBACK_FE_SLOTS];
    size_t fe_cand_cnt = 0u;
    uint32_t pcm_dev = 0u;
    if (use_usb_dac_card) {
        pcm_dev = XR_AUDIO_PCM_DEV_USB_DAC_BASE + (uint32_t)dac_plan.card_idx;
    } else if (usb_adc_card >= 1) {
        pcm_dev = XR_AUDIO_PCM_DEV_USB_DAC_BASE + (uint32_t)usb_adc_card;
    } else if (is_capture) {
        pcm_dev = xr_audio_select_pcm_device(true, req->stream_flags, cm);
    } else {
        if (req_route >= 1u && req_route < 100u) {
            __atomic_store_n(&ctx->active_out_route, req_route, __ATOMIC_RELEASE);
        }
        fe_cand_cnt = xr_audio_build_playback_fe_candidates(req->stream_flags,
                                                            __atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE),
                                                            fe_cands);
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

    if (want_pop_guard) {
        /* R3.5.7-C (Ring 3 reopen): Reset SpatialDap IIR/xtalk state BEFORE XML route & pcm_open. */
        xr_audio_pop_guard_reset_spatial_dap_locked(ctx, hw_rate);
    }

    if (is_incall_rec) {
        apply_incall_rec_route(ctx);
    } else if (is_capture) {
        if (req->initial_route >= 100u) __atomic_store_n(&ctx->active_in_route, req->initial_route, __ATOMIC_RELEASE);
        if (!xr_audio_is_aidl_incall_owned(ctx) && usb_adc_card < 1) {
            /* Match ALSA FE mixer path strictly to pcm_dev (dev=1 -> XR_media1 "record fast",
             * dev=2 -> XR_media2 "record primary"; never bind XR_Voice on media1/media2!). */
            apply_xml_route_in_for_dev(ctx, pcm_dev,
                                       in_route_to_xml_path_for_dev(ctx->active_in_route, pcm_dev, false),
                                       in_route_to_dev_path(ctx->active_in_route));
        }
    } else {
        if (req_route >= 1u && req_route < 100u) {
            __atomic_store_n(&ctx->active_out_route, req_route, __ATOMIC_RELEASE);
        }
        if (!use_usb_dac_card && ctx->mock_mode) {
            uint32_t cur_out_rt = __atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE);
            const char *uc = out_route_to_xml_path_for_dev(cur_out_rt, pcm_dev, false);
            if (!xr_audio_is_aidl_incall_owned(ctx)) {
                apply_xml_route_out_for_fe(ctx, pcm_dev, uc,
                                           out_route_to_dev_path(cur_out_rt));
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
    uint32_t cap_period_frames = 0u;
    uint32_t usb_open_silence_frames = 0u;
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
                    cap_period_frames = ucfg.period_size;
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
        if (use_usb_dac_card) {
            bool muted_spk_early = false;
            int saved_b = -1, saved_t = -1;
            bool saved_amp = false;
            bool prev_soft = ctx->spk_amp_soft_pending;
            if (strcmp(ctx->active_dev_out, "speaker") == 0 &&
                !xr_audio_is_aidl_incall_owned(ctx) &&
                __atomic_load_n(&ctx->call_mode, __ATOMIC_ACQUIRE) != DIJUN_AUDIO_MODE_IN_CALL &&
                !xr_has_other_card0_speaker_stream(ctx, NULL)) {
                xr_save_spk_amp_enable_locked(ctx, &saved_b, &saved_t, &saved_amp);
                sync_alsa_out_controls(ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET);
                muted_spk_early = true;
            }
            int open_rc = xr_audio_open_usb_with_mixer_locked(ctx, NULL, &dac_plan, bit_perfect,
                                                              NULL, &hw_pcm, &usb_dac_fd,
                                                              &usb_open_silence_frames);
            if (open_rc != 0) {
                __atomic_store_n(&ctx->active_out_route, saved_out_route, __ATOMIC_RELEASE);
                if (muted_spk_early) {
                    xr_restore_spk_amp_enable_locked(ctx, saved_b, saved_t, saved_amp);
                    ctx->spk_amp_soft_pending = prev_soft;
                }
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
            /* R4P8-A1 R2: Fast-path shared_cap reuse under stream_lock BEFORE touching
             * cap_hw_lock, so CreateCapture never stalls behind a sibling pcm_wait/pcm_readi. */
            if (ctx->shared_cap_pcm != NULL && ctx->shared_cap_refs > 0u &&
                ctx->shared_cap_dev == pcm_dev && ctx->shared_cap_ch == req->channels &&
                (ctx->shared_cap_rate == hw_rate ||
                 xr_cap_decim_ratio(ctx->shared_cap_rate, hw_rate) > 1u)) {
                hw_pcm = ctx->shared_cap_pcm;
                hw_rate = ctx->shared_cap_rate;
                cap_period_frames = ctx->shared_cap_period_frames;
                ctx->shared_cap_refs++;
                uses_shared_cap = true;
                bridge_diag_logf("pcm_open shared_cap fast_reuse dev=%u is_cap=1 req_rate=%u hw_rate=%u ch=%u refs=%u",
                                 pcm_dev, req->sample_rate, hw_rate, req->channels, ctx->shared_cap_refs);
            } else {
                if (usb_adc_card < 1 && pcm_dev < 4u &&
                    ctx->cap_hw_rate_cached[pcm_dev] > hw_rate &&
                    xr_cap_decim_ratio(ctx->cap_hw_rate_cached[pcm_dev], hw_rate) > 1u) {
                    hw_rate = ctx->cap_hw_rate_cached[pcm_dev];
                }
                pthread_mutex_lock(&ctx->cap_hw_lock);
                if (ctx->shared_cap_pcm != NULL && ctx->shared_cap_refs > 0u &&
                    ctx->shared_cap_dev == pcm_dev && ctx->shared_cap_ch == req->channels &&
                    (ctx->shared_cap_rate == hw_rate ||
                     xr_cap_decim_ratio(ctx->shared_cap_rate, hw_rate) > 1u)) {
                    hw_pcm = ctx->shared_cap_pcm;
                    hw_rate = ctx->shared_cap_rate;
                    cap_period_frames = ctx->shared_cap_period_frames;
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
                        cap_period_frames = pcfg.period_size;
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
                    if (attempt == 1) {
                        ctx->in_ctl_synced = false;
                        ctx->in_ctl_force_resync = true;
                        sync_alsa_in_controls_for_dev(ctx, ctx->active_in_route, pcm_dev);
                    }
                }
                /* If low-latency pcmC0D1c is busy/unrouted during voice_comm (4097), fall back to pcmC0D2c */
                if (!hw_pcm && pcm_dev == 1u) {
                    pcm_dev = 2u;
                    flags = (flags & ~DIJUN_AUDIO_FLAG_LOW_LATENCY) | DIJUN_AUDIO_FLAG_PRIMARY;
                    if (usb_adc_card < 1 &&
                        ctx->cap_hw_rate_cached[2u] > hw_rate &&
                        xr_cap_decim_ratio(ctx->cap_hw_rate_cached[2u], hw_rate) > 1u) {
                        hw_rate = ctx->cap_hw_rate_cached[2u];
                        pcfg.rate = hw_rate;
                    }
                    pcfg.period_size = (hw_rate / 50u >= 16u) ? (hw_rate / 50u) : 16u;
                    if (!xr_audio_is_aidl_incall_owned(ctx)) {
                        apply_xml_route_in_for_dev(ctx, pcm_dev,
                                                   in_route_to_xml_path_for_dev(ctx->active_in_route, pcm_dev, false),
                                                   in_route_to_dev_path(ctx->active_in_route));
                    }
                    if (ctx->shared_cap_pcm != NULL && ctx->shared_cap_refs > 0u &&
                        ctx->shared_cap_dev == pcm_dev && ctx->shared_cap_ch == req->channels &&
                        (ctx->shared_cap_rate == hw_rate ||
                         xr_cap_decim_ratio(ctx->shared_cap_rate, hw_rate) > 1u)) {
                        hw_pcm = ctx->shared_cap_pcm;
                        hw_rate = ctx->shared_cap_rate;
                        cap_period_frames = ctx->shared_cap_period_frames;
                        ctx->shared_cap_refs++;
                        uses_shared_cap = true;
                        bridge_diag_logf("pcm_open fallback_dev2 shared_cap reuse req_rate=%u hw_rate=%u ch=%u refs=%u",
                                         req->sample_rate, hw_rate, req->channels, ctx->shared_cap_refs);
                    } else {
                        errno = 0;
                        hw_pcm = ctx->fn_pcm_open(0, pcm_dev, TINYALSA_PCM_IN, &pcfg);
                        saved_errno = errno;
                        if (hw_pcm && ctx->fn_pcm_is_ready(hw_pcm)) {
                            cap_period_frames = pcfg.period_size;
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
                        cap_period_frames = ctx->shared_cap_period_frames;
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
                            cap_period_frames = pcfg.period_size;
                            if (usb_adc_card < 1 && pcm_dev < 4u && cand_rate > orig_hw_rate &&
                                xr_cap_decim_ratio(cand_rate, orig_hw_rate) > 1u) {
                                ctx->cap_hw_rate_cached[pcm_dev] = cand_rate;
                            }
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
                    if (pcm_dev < 4u) ctx->cap_hw_rate_cached[pcm_dev] = 0u;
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
                    if (ctx->shared_cap_refs == 0u) {
                        ctx->shared_cap_pcm = hw_pcm;
                        ctx->shared_cap_dev = pcm_dev;
                        ctx->shared_cap_rate = hw_rate;
                        ctx->shared_cap_ch = req->channels;
                        ctx->shared_cap_period_frames = cap_period_frames;
                        ctx->shared_cap_refs = 1u;
                        uses_shared_cap = true;
                    } else if (ctx->shared_cap_dev == pcm_dev &&
                               ctx->shared_cap_ch == req->channels &&
                               ctx->shared_cap_rate == hw_rate) {
                        /* Re-attach recovered handle to all existing live shared_cap peers without
                         * clobbering shared_cap_refs (prevents premature close & UAF). */
                        ctx->shared_cap_pcm = hw_pcm;
                        ctx->shared_cap_period_frames = cap_period_frames;
                        ctx->shared_cap_err_streak = 0u;
                        for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
                            if (ctx->streams[i].in_use && ctx->streams[i].is_capture &&
                                ctx->streams[i].uses_shared_cap) {
                                ctx->streams[i].tinyalsa_pcm = hw_pcm;
                                ctx->streams[i].cap_period_frames = cap_period_frames;
                            }
                        }
                        ctx->shared_cap_refs++;
                        uses_shared_cap = true;
                    }
                    /* If live shared_cap peers exist with incompatible geometry, keep this stream
                     * non-shared (uses_shared_cap=false) so shared_cap_refs is never corrupted. */
                }
                pthread_mutex_unlock(&ctx->cap_hw_lock);
                }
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
                if (!xr_audio_is_aidl_incall_owned(ctx)) {
                    apply_xml_route_out_for_fe(ctx, cand_dev, uc,
                                               out_route_to_dev_path(ctx->active_out_route));
                } else {
                    apply_fe_only_xml_route_out(ctx, cand_dev, uc);
                }
                /* b000030 T3: Refresh flags AFTER apply_xml_route_out_for_fe -> sync_alsa_out_controls
                 * has updated smartpa_protected, eliminating stale flags=0x2202 with smartpa=1. */
                xr_audio_sync_smartpa_flags(ctx, is_capture, bit_perfect, dp_bit_exact, &flags);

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
                            void *mx = xr_card0_mixer_acquire(ctx);
                            if (mx) {
                                mixer_set_int_force(ctx, mx, mx_ctl, 1);
                                xr_card0_mixer_release(ctx);
                            }
                        }
                        sync_alsa_out_controls(ctx, ctx->active_out_route);
                        xr_audio_sync_smartpa_flags(ctx, is_capture, bit_perfect, dp_bit_exact, &flags);
                    }
                }
                if (!hw_pcm && !had_fe_active) {
                    reset_fe_xml_route_out(ctx, cand_dev);
                }
            }
            if (!hw_pcm) {
                if (!has_stream_dir(ctx, false, false) && !xr_audio_is_fk_incall(ctx)) {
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
                    cap_period_frames = pcfg.period_size;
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
                    cap_period_frames = pcfg.period_size;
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
    xr_audio_sync_smartpa_flags(ctx, is_capture, bit_perfect, dp_bit_exact, &flags);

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
    slot->cap_epoch = 1u;
    slot->render_inflight = false;
    slot->render_needs_prepare = false;
    slot->render_io_pcm = NULL;
    slot->render_io_pcm_close_pending = false;
    slot->render_io_usb_fd = -1;
    slot->render_io_usb_fd_close_pending = false;
    slot->render_io_is_card0 = false;
    slot->render_io_card0_dev = 0u;
    slot->render_io_pin_cnt = 0u;
    slot->render_io_abort = false;
    slot->bp_preroute_drain_pending = false;
    slot->render_epoch = 1u;
    slot->cap_err_streak = 0u;
    slot->cap_period_frames = cap_period_frames;
    slot->usb_dac_card_idx = use_usb_dac_card ? dac_plan.card_idx : -1;
    slot->usb_dac_fd = usb_dac_fd;
    slot->usb_dac_alsa_fmt = use_usb_dac_card ? dac_plan.alsa_fmt : DIJUN_ALSA_FMT_S16_LE;
    if (bit_perfect || usb_pathb_wide) {
        slot->ring_sample_fmt = usb_ring_fmt_planned;
    } else if (dp_bit_exact) {
        slot->ring_sample_fmt = (dp_be_fmt == TINYALSA_PCM_FORMAT_S32)
                                    ? DIJUN_ALSA_FMT_S32_LE
                                    : ((dp_be_fmt == TINYALSA_PCM_FORMAT_S24_3LE)
                                           ? DIJUN_ALSA_FMT_S24_3LE
                                           : ((dp_be_fmt == TINYALSA_PCM_FORMAT_S24_LE)
                                                  ? DIJUN_ALSA_FMT_S24_LE
                                                  : DIJUN_ALSA_FMT_S16_LE));
    } else if (eff_bits == 32u) {
        slot->ring_sample_fmt = DIJUN_ALSA_FMT_S32_LE;
    } else if (eff_bits == 24u) {
        slot->ring_sample_fmt = DIJUN_ALSA_FMT_S24_3LE;
    } else {
        slot->ring_sample_fmt = DIJUN_ALSA_FMT_S16_LE;
    }
    slot->dop_dsd_rate = bit_perfect ? dac_plan.dop_dsd_rate : 0u;
    slot->usb_migrate_last_try_ms = 0ull;
    if (want_pop_guard && !xr_audio_is_dsd_stream(slot)) {
        uint32_t pg_route = use_usb_dac_card
                                ? DIJUN_AUDIO_ROUTE_USB_HEADSET
                                : __atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE);
        xr_audio_arm_pop_guard_locked(ctx, slot, xr_audio_pop_guard_preroll_ms_for_route(pg_route),
                                      pg_route, false);
        if (use_usb_dac_card && usb_open_silence_frames > 0u) {
            slot->pop_guard_preroll_frames =
                (slot->pop_guard_preroll_frames > usb_open_silence_frames)
                    ? (slot->pop_guard_preroll_frames - usb_open_silence_frames)
                    : 0u;
        }
    }
    slot->usb_adc_card_idx = usb_adc_card;
    slot->usb_adc_fd = usb_adc_fd;
    slot->usb_adc_hw_rate = usb_adc_hw_rate;
    slot->usb_adc_hw_ch = usb_adc_hw_ch;
    slot->usb_adc_hw_bits = usb_adc_hw_bits;
    if (is_incall_rec) {
        ctx->incall_rec_active_count++;
    }
    if (use_usb_dac_card) {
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

int xr_audio_open_stream(struct xr_audio_ctx *ctx, bool is_capture,
                         const struct dijun_audio_open_req *req,
                         struct dijun_audio_open_resp *resp,
                         int *out_dup_shm_fd, int *out_dup_evt_fd) {
    if (!ctx || !ctx->initialized) return -EINVAL;
    __atomic_fetch_add(&ctx->route_switch_waiters, 1u, __ATOMIC_ACQ_REL);
    pthread_mutex_lock(&ctx->stream_lock);
    __atomic_fetch_sub(&ctx->route_switch_waiters, 1u, __ATOMIC_RELEASE);
    int rc = xr_audio_open_stream_locked(ctx, is_capture, req, resp, out_dup_shm_fd, out_dup_evt_fd);
    pthread_mutex_unlock(&ctx->stream_lock);
    if (!is_capture) {
        xr_audio_bt_spat_notify_route_or_mode(ctx);
    }
    return rc;
}

static int xr_audio_close_stream_locked(struct xr_audio_ctx *ctx, uint32_t stream_id) {
    struct xr_audio_stream *s = find_stream(ctx, stream_id);
    if (!s) return -ENOENT;
    if (s->is_capture) {
        s->cap_epoch++;
        if (s->cap_epoch == 0u) s->cap_epoch = 1u;
        __atomic_store_n(&s->running, false, __ATOMIC_RELEASE);
        while (s && s->is_capture && s->cap_inflight) {
            pthread_cond_wait(&ctx->cap_inflight_cv, &ctx->stream_lock);
            s = find_stream(ctx, stream_id);
        }
        if (!s) return -ENOENT;
    } else {
        xr_audio_render_bump_epoch_locked(s);
        __atomic_store_n(&s->running, false, __ATOMIC_RELEASE);
        if (s->render_inflight) {
            __atomic_fetch_add(&ctx->route_switch_waiters, 1u, __ATOMIC_ACQ_REL);
            while (s && !s->is_capture && s->render_inflight) {
                pthread_cond_wait(&ctx->render_inflight_cv, &ctx->stream_lock);
                s = find_stream(ctx, stream_id);
            }
            __atomic_fetch_sub(&ctx->route_switch_waiters, 1u, __ATOMIC_RELEASE);
        }
        if (!s) return -ENOENT;
    }
    bool is_cap = s->is_capture;
    bool was_incall_rec = s->is_incall_rec;
    bool was_bp = xr_stream_uses_usb_out(s);
    uint32_t closed_pcm_dev = s->pcm_device_id;
    if (s->uses_shared_cap) {
        if (ctx->shared_cap_refs > 0u) ctx->shared_cap_refs--;
        void *old_shared = NULL;
        if (ctx->shared_cap_refs == 0u) {
            pthread_mutex_lock(&ctx->cap_hw_lock);
            old_shared = ctx->shared_cap_pcm;
            ctx->shared_cap_pcm = NULL;
            pthread_mutex_unlock(&ctx->cap_hw_lock);
        }
        s->tinyalsa_pcm = NULL;
        s->uses_shared_cap = false;
        if (old_shared && ctx->fn_pcm_close) {
            ctx->fn_pcm_close(old_shared);
        }
    } else if (s->tinyalsa_pcm) {
        void *old_pcm = s->tinyalsa_pcm;
        s->tinyalsa_pcm = NULL;
        if (ctx->fn_pcm_close) ctx->fn_pcm_close(old_pcm);
    }
    if (s->usb_dac_fd >= 0) {
        int ufd = s->usb_dac_fd;
        s->usb_dac_fd = -1;
        close(ufd);
    }
    if (s->usb_adc_fd >= 0) {
        int afd = s->usb_adc_fd;
        s->usb_adc_fd = -1;
        close(afd);
    }
    if (s->ring && s->shm_bytes > 0) {
        munmap(s->ring, s->shm_bytes);
        s->ring = NULL;
    }
    if (s->evt_fd >= 0) { int efd = s->evt_fd; s->evt_fd = -1; close(efd); }
    if (s->shm_fd >= 0) { int sfd = s->shm_fd; s->shm_fd = -1; close(sfd); }
    s->in_use = false;
    s->is_incall_rec = false;
    s->bit_perfect_active = false;
    s->dp_bit_exact_active = false;
    s->usb_dac_card_idx = -1;
    s->usb_adc_card_idx = -1;
    s->dop_dsd_rate = 0u;
    s->render_needs_prepare = false;
    s->render_io_pcm = NULL;
    s->render_io_pcm_close_pending = false;
    s->render_io_usb_fd = -1;
    s->render_io_is_card0 = false;
    s->render_io_card0_dev = 0u;
    s->render_io_pin_cnt = 0u;
    __atomic_store_n(&s->render_io_abort, false, __ATOMIC_RELEASE);
    s->bp_preroute_drain_pending = false;
    __atomic_store_n(&s->render_io_usb_fd_close_pending, false, __ATOMIC_RELEASE);
    if (was_bp) {
        xr_clear_active_dac_plan_if_idle(ctx, s);
    }
    __atomic_store_n(&s->running, false, __ATOMIC_RELEASE);
    if (was_incall_rec) {
        if (ctx->incall_rec_active_count > 0u) ctx->incall_rec_active_count--;
        if (ctx->incall_rec_active_count == 0u) {
            reset_incall_rec_route(ctx);
        }
    } else if (!was_bp && !xr_audio_is_fk_incall(ctx)) {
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
                xr_audio_reset_dsp_reprobe_state(ctx, true);
            }
        }
    }
    if (!is_cap) {
        xr_audio_maybe_flush_spk_amp_soft_locked(ctx);
    }
    if (was_bp) {
        xr_audio_write_runtime_state(ctx);
    }
    return 0;
}

int xr_audio_close_stream(struct xr_audio_ctx *ctx, uint32_t stream_id) {
    if (!ctx || !ctx->initialized) return -EINVAL;
    __atomic_fetch_add(&ctx->route_switch_waiters, 1u, __ATOMIC_ACQ_REL);
    pthread_mutex_lock(&ctx->stream_lock);
    __atomic_fetch_sub(&ctx->route_switch_waiters, 1u, __ATOMIC_RELEASE);
    int rc = xr_audio_close_stream_locked(ctx, stream_id);
    pthread_mutex_unlock(&ctx->stream_lock);
    return rc;
}

static int xr_audio_usb_ioctl(struct xr_audio_ctx *ctx, int fd, unsigned long req, void *arg) {
    if (fd < 0) return -EBADF;
    errno = 0;
    int rc = (ctx && ctx->fn_usb_ioctl) ? ctx->fn_usb_ioctl(fd, req, arg)
                                        : (arg ? ioctl(fd, req, arg) : ioctl(fd, req));
    if (rc >= 0) return 0;
    if (rc < -1 && rc >= -4095) return rc;
    int e = errno;
    return (e > 0) ? -e : -EIO;
}

/* R4-A2 (R4-10 Fix 3): Bounded poll(POLLOUT) retry loop for O_NONBLOCK direct ALSA USB writes.
 * Eliminates -EAGAIN frame drops while bounding worst-case stall strictly < 50ms (40ms budget),
 * aborting immediately (<1ms) with -ENODEV on unplug (POLLERR|POLLHUP|POLLNVAL), yielding in
 * <=4ms to concurrent SET_ROUTE/SET_CALL_MODE/CLOSE_STREAM waiters, retrying -EINTR, rejecting
 * zero-frame silent drops, and reporting exact partial frames written to avoid duplicate replay. */
#define XR_AUDIO_USB_WRITE_POLL_BUDGET_MS 40ull
#define XR_AUDIO_USB_WRITE_POLL_SLICE_MS  4
#define XR_AUDIO_USB_WRITE_MAX_POLLS      16u

static int xr_audio_usb_poll_out(struct xr_audio_ctx *ctx, int fd, int timeout_ms,
                                 short *out_revents) {
    if (out_revents) *out_revents = 0;
    if (fd < 0) return -EBADF;
    if (ctx && ctx->fn_usb_poll) {
        return ctx->fn_usb_poll(fd, POLLOUT, timeout_ms, out_revents);
    }
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLOUT;
    pfd.revents = 0;
    int prc = poll(&pfd, 1, timeout_ms);
    if (prc < 0) return -errno;
    if (out_revents) *out_revents = pfd.revents;
    return prc;
}

static int xr_audio_usb_write_frames_ex(struct xr_audio_ctx *ctx, int fd,
                                        const void *buf, uint32_t total_frames,
                                        uint32_t bytes_per_frame,
                                        const bool *abort_flag,
                                        uint32_t *out_written_frames) {
    if (out_written_frames) *out_written_frames = 0u;
    if (fd < 0) return -EBADF;
    if (total_frames == 0u) return 0;
    if (!buf || bytes_per_frame == 0u || bytes_per_frame > 32u) return -EINVAL;

    const uint8_t *cur = (const uint8_t *)buf;
    uint32_t rem = total_frames;
    uint32_t total_written = 0u;
    bool epipe_retried = false;
    uint32_t poll_cnt = 0u;
    uint32_t partial_iters = 0u;
    uint32_t eintr_cnt = 0u;
    uint32_t consec_instant_pollout = 0u;
    uint64_t deadline_ms = 0ull;

    while (rem > 0u) {
        if ((ctx && __atomic_load_n(&ctx->render_io_abort_all, __ATOMIC_ACQUIRE)) ||
            (abort_flag && __atomic_load_n(abort_flag, __ATOMIC_ACQUIRE))) {
            if (out_written_frames) *out_written_frames = total_written;
            return -EAGAIN;
        }
        struct xr_alsa_xferi xf;
        memset(&xf, 0, sizeof(xf));
        xf.buf = (void *)cur;
        xf.frames = rem;
        int irc = xr_audio_usb_ioctl(ctx, fd, XR_SNDRV_PCM_IOCTL_WRITEI_FRAMES, &xf);
        if (irc == -EINTR) {
            eintr_cnt++;
            if (eintr_cnt >= 8u ||
                (ctx && __atomic_load_n(&ctx->render_io_abort_all, __ATOMIC_ACQUIRE)) ||
                (abort_flag && __atomic_load_n(abort_flag, __ATOMIC_ACQUIRE))) {
                if (out_written_frames) *out_written_frames = total_written;
                return -EINTR;
            }
            continue;
        }
        if (irc == -EPIPE && !epipe_retried) {
            epipe_retried = true;
            (void)xr_audio_usb_ioctl(ctx, fd, XR_SNDRV_PCM_IOCTL_PREPARE, NULL);
            memset(&xf, 0, sizeof(xf));
            xf.buf = (void *)cur;
            xf.frames = rem;
            irc = xr_audio_usb_ioctl(ctx, fd, XR_SNDRV_PCM_IOCTL_WRITEI_FRAMES, &xf);
        }
        if (irc == 0) {
            if (xf.result < 0) {
                if (out_written_frames) *out_written_frames = total_written;
                return (xf.result >= -4095) ? (int)xf.result : -EIO;
            }
            if (xf.result > 0) {
                uint32_t wrote = ((unsigned long)xf.result > (unsigned long)rem)
                                     ? rem
                                     : (uint32_t)xf.result;
                total_written += wrote;
                cur += (size_t)wrote * bytes_per_frame;
                rem -= wrote;
                consec_instant_pollout = 0u;
                if (rem == 0u) {
                    if (out_written_frames) *out_written_frames = total_written;
                    return 0;
                }
                partial_iters++;
                if (partial_iters >= 16u) {
                    if (out_written_frames) *out_written_frames = total_written;
                    return -EAGAIN;
                }
                continue;
            }
            /* xf.result == 0: zero frames accepted -> treat as transient -EAGAIN (never drop!) */
            irc = -EAGAIN;
        }
        if (irc != -EAGAIN && irc != -EWOULDBLOCK) {
            if (out_written_frames) *out_written_frames = total_written;
            return irc;
        }
        if (ctx) {
            __atomic_fetch_add(&ctx->stat_usb_eagain_retries, 1ull, __ATOMIC_RELAXED);
            if (__atomic_load_n(&ctx->route_switch_waiters, __ATOMIC_ACQUIRE) > 0u) {
                if (out_written_frames) *out_written_frames = total_written;
                return -EAGAIN;
            }
        }
        if ((ctx && __atomic_load_n(&ctx->render_io_abort_all, __ATOMIC_ACQUIRE)) ||
            (abort_flag && __atomic_load_n(abort_flag, __ATOMIC_ACQUIRE))) {
            if (out_written_frames) *out_written_frames = total_written;
            return -EAGAIN;
        }
        uint64_t now_ms = br_mono_ms();
        if (deadline_ms == 0ull) {
            deadline_ms = now_ms + XR_AUDIO_USB_WRITE_POLL_BUDGET_MS;
        }
        if (poll_cnt >= XR_AUDIO_USB_WRITE_MAX_POLLS || now_ms >= deadline_ms) {
            if (out_written_frames) *out_written_frames = total_written;
            return -EAGAIN;
        }
        uint64_t rem_ms = deadline_ms - now_ms;
        int slice = (rem_ms > (uint64_t)XR_AUDIO_USB_WRITE_POLL_SLICE_MS)
                        ? XR_AUDIO_USB_WRITE_POLL_SLICE_MS
                        : (int)rem_ms;
        if (slice < 1) slice = 1;
        short rev = 0;
        uint64_t pt0 = now_ms;
        int prc = xr_audio_usb_poll_out(ctx, fd, slice, &rev);
        poll_cnt++;
        if (prc < 0) {
            if (prc == -EINTR) continue;
            if (out_written_frames) *out_written_frames = total_written;
            return prc;
        }
        if (prc > 0) {
            if ((rev & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                if (ctx) {
                    __atomic_fetch_add(&ctx->stat_usb_poll_hup_aborts, 1ull, __ATOMIC_RELAXED);
                }
                if (out_written_frames) *out_written_frames = total_written;
                return -ENODEV;
            }
            if ((rev & POLLOUT) != 0 && br_mono_ms() == pt0) {
                consec_instant_pollout++;
                if (consec_instant_pollout >= 4u && (!ctx || !ctx->fn_usb_poll)) {
                    if ((ctx && __atomic_load_n(&ctx->route_switch_waiters, __ATOMIC_ACQUIRE) > 0u) ||
                        (abort_flag && __atomic_load_n(abort_flag, __ATOMIC_ACQUIRE))) {
                        if (out_written_frames) *out_written_frames = total_written;
                        return -EAGAIN;
                    }
                    struct timespec ts = { 0, 1000000l };
                    (void)nanosleep(&ts, NULL);
                }
            } else {
                consec_instant_pollout = 0u;
            }
        } else {
            consec_instant_pollout = 0u;
        }
    }
    if (out_written_frames) *out_written_frames = total_written;
    return 0;
}

static int xr_audio_usb_write_frames_locked(struct xr_audio_ctx *ctx, int fd,
                                            const void *buf, uint32_t total_frames,
                                            uint32_t bytes_per_frame,
                                            uint32_t *out_written_frames) {
    return xr_audio_usb_write_frames_ex(ctx, fd, buf, total_frames, bytes_per_frame,
                                        NULL, out_written_frames);
}

static int xr_audio_stream_ctl_locked(struct xr_audio_ctx *ctx, uint16_t opcode,
                                      uint32_t stream_id, uint32_t arg_u32) {
    if (!ctx || !ctx->initialized) return -EINVAL;
    if (opcode == DIJUN_AUDIO_OP_SET_MIC_MUTE) {
        bool mm = (arg_u32 != 0);
        __atomic_store_n(&ctx->mic_muted, mm, __ATOMIC_RELEASE);
        if (xr_audio_is_aidl_incall_owned(ctx)) {
            (void)xr_bndk_enqueue_locked(ctx, XR_BNDK_DIRTY_MUTE,
                                         __atomic_load_n(&ctx->call_mode, __ATOMIC_ACQUIRE),
                                         __atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE),
                                         ctx->voice_vol_q20, mm);
        }
        return 0;
    }
    if (opcode == DIJUN_AUDIO_OP_SET_VOICE_VOL) {
        if (arg_u32 > 1000000u) return -EINVAL;
        ctx->voice_vol_q20 = arg_u32;
        if (xr_audio_is_aidl_incall_owned(ctx)) {
            (void)xr_bndk_enqueue_locked(ctx, XR_BNDK_DIRTY_VOL,
                                         __atomic_load_n(&ctx->call_mode, __ATOMIC_ACQUIRE),
                                         __atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE),
                                         arg_u32,
                                         __atomic_load_n(&ctx->mic_muted, __ATOMIC_ACQUIRE));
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
            if (!xr_audio_is_aidl_incall_owned(ctx) && s->usb_adc_card_idx < 1) {
                apply_xml_route_in_for_dev(ctx, s->pcm_device_id,
                                           in_route_to_xml_path_for_dev(ctx->active_in_route, s->pcm_device_id, false),
                                           in_route_to_dev_path(ctx->active_in_route));
            }
            /* MOD10 10.2 / Fix-R2: Clear stale ALSA overrun state ONLY on genuine pause -> resume
             * (after STOP_CAPTURE), NOT on freshly opened capture streams so xring_audio_asoc
             * xr_pcm_prepare() is invoked once by tinyalsa pcm_readi() matching R2 mic-PASS. */
            if (!was_running && s->cap_needs_prepare) {
                int prep_rc = 0;
                int prep_errno = 0;
                if (s->tinyalsa_pcm && ctx->fn_pcm_prepare) {
                    pthread_mutex_lock(&ctx->cap_hw_lock);
                    if (!s->uses_shared_cap) {
                        if (s->tinyalsa_pcm) {
                            errno = 0;
                            prep_rc = ctx->fn_pcm_prepare(s->tinyalsa_pcm);
                            prep_errno = errno;
                        }
                    } else {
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
                        if (!peer_running && ctx->shared_cap_pcm) {
                            errno = 0;
                            prep_rc = ctx->fn_pcm_prepare(ctx->shared_cap_pcm);
                            prep_errno = errno;
                        }
                    }
                    pthread_mutex_unlock(&ctx->cap_hw_lock);
                }
                if (prep_rc >= 0 && s->usb_adc_fd >= 0) {
                    pthread_mutex_lock(&ctx->cap_hw_lock);
                    struct stat ust;
                    if (s->usb_adc_fd >= 0 && fstat(s->usb_adc_fd, &ust) == 0 && S_ISCHR(ust.st_mode)) {
                        errno = 0;
                        if (ioctl(s->usb_adc_fd, XR_SNDRV_PCM_IOCTL_PREPARE) < 0) {
                            prep_errno = errno;
                            prep_rc = (prep_errno > 0) ? -prep_errno : -EIO;
                        }
                    }
                    pthread_mutex_unlock(&ctx->cap_hw_lock);
                }
                if (prep_rc < 0) {
                    return (prep_rc < -1 && prep_rc >= -4095)
                               ? prep_rc
                               : ((prep_errno > 0 && prep_errno <= 4095) ? -prep_errno : -EIO);
                }
                s->cap_needs_prepare = false;
            }
            if (!was_running) {
                s->cap_epoch++;
                if (s->cap_epoch == 0u) s->cap_epoch = 1u;
                s->capture_phase = 0u;
            }
        } else if (!xr_stream_uses_usb_out(s)) {
            const char *uc = out_route_to_xml_path_for_dev(ctx->active_out_route, s->pcm_device_id, false);
            if (!uc) {
                uc = out_route_to_xml_path_for_dev(ctx->active_out_route, 1u, false);
            }
            if (!xr_audio_is_aidl_incall_owned(ctx)) {
                apply_xml_route_out_for_fe(ctx, s->pcm_device_id, uc,
                                           out_route_to_dev_path(ctx->active_out_route));
            } else {
                apply_fe_only_xml_route_out(ctx, s->pcm_device_id, uc);
            }
            if (s->dp_mi2s0_active) {
                (void)xr_audio_write_dp_mi2s0_kctl(ctx, s->dp_be_rate_hz, s->dp_be_bits,
                                                   s->dp_be_ch, s->dp_be_pcm_fmt);
                if (s->tinyalsa_pcm && ctx->fn_pcm_prepare) {
                    if (s->render_inflight) {
                        s->render_needs_prepare = true;
                    } else {
                        (void)ctx->fn_pcm_prepare(s->tinyalsa_pcm);
                    }
                }
            }
        }
        __atomic_store_n(&s->running, true, __ATOMIC_RELEASE);
        s->paused = false;
        if (!s->is_capture && !s->render_inflight && s->pop_guard_preroll_frames > 0u) {
            (void)xr_audio_emit_pop_guard_preroll_locked(ctx, s);
        }
        return 0;
    }
    case DIJUN_AUDIO_OP_STOP_RENDER:
    case DIJUN_AUDIO_OP_STOP_CAPTURE:
        __atomic_store_n(&s->running, false, __ATOMIC_RELEASE);
        s->paused = false;
        if (s->is_capture) {
            s->cap_needs_prepare = true;
            s->cap_epoch++;
            if (s->cap_epoch == 0u) s->cap_epoch = 1u;
            s->capture_phase = 0u;
        } else {
            s->bp_preroute_drain_pending = false;
            xr_audio_render_bump_epoch_locked(s);
        }
        if (s->is_incall_rec) {
            if (!has_incall_rec_stream(ctx, true)) {
                reset_incall_rec_route(ctx);
            }
        } else if (!xr_stream_uses_usb_out(s) && !xr_audio_is_fk_incall(ctx)) {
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
        if (!s->is_capture) {
            xr_audio_maybe_flush_spk_amp_soft_locked(ctx);
        }
        return 0;
    case DIJUN_AUDIO_OP_PAUSE_RENDER:
        if (!__atomic_load_n(&s->running, __ATOMIC_ACQUIRE)) return -EINVAL;
        s->paused = true;
        if (!s->is_capture) {
            xr_audio_maybe_flush_spk_amp_soft_locked(ctx);
        }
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
        xr_audio_render_bump_epoch_locked(s);
        if (s->render_inflight) {
            s->render_needs_prepare = true;
        } else {
            if (s->tinyalsa_pcm && ctx->fn_pcm_prepare) {
                (void)ctx->fn_pcm_prepare(s->tinyalsa_pcm);
            }
            if (s->usb_dac_fd >= 0) {
                (void)xr_audio_usb_ioctl(ctx, s->usb_dac_fd, XR_SNDRV_PCM_IOCTL_DROP, NULL);
                (void)xr_audio_usb_ioctl(ctx, s->usb_dac_fd, XR_SNDRV_PCM_IOCTL_PREPARE, NULL);
            }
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

int xr_audio_stream_ctl(struct xr_audio_ctx *ctx, uint16_t opcode,
                        uint32_t stream_id, uint32_t arg_u32) {
    if (!ctx || !ctx->initialized) return -EINVAL;
    __atomic_fetch_add(&ctx->route_switch_waiters, 1u, __ATOMIC_ACQ_REL);
    pthread_mutex_lock(&ctx->stream_lock);
    __atomic_fetch_sub(&ctx->route_switch_waiters, 1u, __ATOMIC_RELEASE);
    int rc = xr_audio_stream_ctl_locked(ctx, opcode, stream_id, arg_u32);
    pthread_mutex_unlock(&ctx->stream_lock);
    return rc;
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

static void xr_activate_alsa_incall_fallback(struct xr_audio_ctx *ctx);

static inline bool xr_is_usb_unplug_error(int err) {
    return (err == -ENODEV || err == -EBADFD || err == -EINVAL ||
            err == -EIO || err == -EPIPE || err == -ENXIO ||
            err == -ESHUTDOWN);
}

static inline bool xr_audio_is_dsd_stream(const struct xr_audio_stream *s) {
    if (!s) return false;
    return ((s->stream_flags & (DIJUN_AUDIO_FLAG_USB_NATIVE_DSD | DIJUN_AUDIO_FLAG_USB_DOP_DSD)) != 0u ||
            s->ring_sample_fmt == DIJUN_ALSA_FMT_DSD_U32_BE ||
            s->usb_dac_alsa_fmt == DIJUN_ALSA_FMT_DSD_U32_BE ||
            s->dop_dsd_rate != 0u);
}

/* Wave A2-FIX (P0-2): Strictly forbid migrating DSD or >384kHz streams onto card0 speaker PCM
 * (prevents dijun_src48_reset from clamping >384k->48k and spraying noise into speakers). */
static inline bool xr_audio_stream_forbid_card0_fallback(const struct xr_audio_stream *s) {
    if (!s) return false;
    return xr_audio_is_dsd_stream(s) || (s->sample_rate > 384000u) || (s->hw_sample_rate > 384000u);
}

static bool xr_audio_read_pnp_state(uint32_t *out_event_type,
                                    uint32_t *out_route_id,
                                    uint64_t *out_seq) {
    if (out_event_type) *out_event_type = 0u;
    if (out_route_id) *out_route_id = 0u;
    if (out_seq) *out_seq = 0ull;

    const char *path = getenv("DIJUN_AUDIO_PNP_STATE_PATH");
    if (!path || !path[0]) path = XR_AUDIO_PNP_STATE_DEFAULT;
    int fd = xr_open_reg_nofollow(path, O_RDONLY, 0);
    if (fd < 0) return false;
    char buf[512];
    ssize_t n = xr_read_small_fd(fd, buf, sizeof(buf));
    close(fd);
    if (n <= 0) return false;

    bool seen_any = false;
    char *sp = NULL;
    for (char *ln = strtok_r(buf, "\n", &sp); ln != NULL; ln = strtok_r(NULL, "\n", &sp)) {
        long v = 0l;
        if (strncmp(ln, "event_type=", 11) == 0 && xr_parse_long_strict(ln + 11, &v) && v >= 0l) {
            if (out_event_type) *out_event_type = (uint32_t)v;
            seen_any = true;
        } else if (strncmp(ln, "route_id=", 9) == 0 && xr_parse_long_strict(ln + 9, &v) && v >= 0l) {
            if (out_route_id) *out_route_id = (uint32_t)v;
            seen_any = true;
        } else if (strncmp(ln, "seq=", 4) == 0 && xr_parse_long_strict(ln + 4, &v) && v >= 0l) {
            if (out_seq) *out_seq = (uint64_t)v;
            seen_any = true;
        }
    }
    return seen_any;
}

static uint32_t xr_audio_pick_unplug_fallback_route_locked(struct xr_audio_ctx *ctx) {
    uint32_t cur_route = __atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE);
    uint32_t cm = __atomic_load_n(&ctx->call_mode, __ATOMIC_ACQUIRE);
    bool in_call = (cm == DIJUN_AUDIO_MODE_IN_CALL ||
                    cm == DIJUN_AUDIO_MODE_IN_COMMUNICATION ||
                    xr_audio_is_fk_incall(ctx));

    /* If route has already been moved to a valid non-USB destination (e.g. BT A2DP/SCO,
     * wired analog headset, explicit call speaker/earpiece, or non-call DP), honor it. */
    if (cur_route >= DIJUN_AUDIO_ROUTE_SPEAKER &&
        cur_route <= DIJUN_AUDIO_ROUTE_DP_AUX &&
        cur_route != DIJUN_AUDIO_ROUTE_USB_HEADSET) {
        if (in_call && cur_route == DIJUN_AUDIO_ROUTE_DP_AUX) {
            return DIJUN_AUDIO_ROUTE_EARPIECE;
        }
        return cur_route;
    }

    /* Re-read live audio_pnp.state to see if another valid non-USB accessory is active. */
    uint32_t pnp_ev = 0u, pnp_rt = 0u;
    uint64_t pnp_seq = 0ull;
    if (xr_audio_read_pnp_state(&pnp_ev, &pnp_rt, &pnp_seq)) {
        if (pnp_ev == 1u &&
            (pnp_rt == DIJUN_AUDIO_ROUTE_WIRED_HEADSET ||
             pnp_rt == DIJUN_AUDIO_ROUTE_WIRED_HEADPHN ||
             (!in_call && pnp_rt == DIJUN_AUDIO_ROUTE_DP_AUX))) {
            return pnp_rt;
        }
    }
    return in_call ? DIJUN_AUDIO_ROUTE_EARPIECE : DIJUN_AUDIO_ROUTE_SPEAKER;
}

static void xr_audio_unpack_raw_to_s16(const uint8_t *raw,
                                       uint32_t frames,
                                       uint32_t channels,
                                       uint32_t bit_width,
                                       uint32_t sample_fmt,
                                       int16_t *dst) {
    if (!raw || !dst || frames == 0u || channels < 1u || channels > 2u) return;
    size_t n_samples = (size_t)frames * channels;
    if (bit_width == 16u && sample_fmt == DIJUN_ALSA_FMT_S16_LE) {
        memcpy(dst, raw, n_samples * sizeof(int16_t));
        return;
    }
    if (bit_width == 24u && sample_fmt == DIJUN_ALSA_FMT_S24_3LE) {
        for (size_t i = 0u; i < n_samples; i++) {
            const uint8_t *p = raw + i * 3u;
            uint16_t u16 = (uint16_t)p[1] | ((uint16_t)p[2] << 8u);
            int16_t v = 0;
            memcpy(&v, &u16, sizeof(v));
            dst[i] = v;
        }
        return;
    }
    if (sample_fmt == DIJUN_ALSA_FMT_S24_LE) {
        for (size_t i = 0u; i < n_samples; i++) {
            const uint8_t *p = raw + i * 4u;
            uint32_t u32 = (uint32_t)p[0] | ((uint32_t)p[1] << 8u) |
                           ((uint32_t)p[2] << 16u) | ((uint32_t)p[3] << 24u);
            uint16_t u16 = (uint16_t)((u32 >> 8u) & 0xFFFFu);
            int16_t v = 0;
            memcpy(&v, &u16, sizeof(v));
            dst[i] = v;
        }
        return;
    }
    /* S32_LE (4B/sample): extract upper 16 bits without signed-shift UB. */
    for (size_t i = 0u; i < n_samples; i++) {
        const uint8_t *p = raw + i * 4u;
        uint16_t u16 = (uint16_t)p[2] | ((uint16_t)p[3] << 8u);
        int16_t v = 0;
        memcpy(&v, &u16, sizeof(v));
        dst[i] = v;
    }
}

/* R8-r5: Render-side lock-split handle retirement & unlocked blocking I/O helpers.
 * While xr_audio_commit_render() executes fn_pcm_writei / fn_pcm_prepare / usb_write outside
 * ctx->stream_lock, concurrent SET_ROUTE / PRE_ROUTE_MUTE / STATUS acquire stream_lock with
 * zero wait; any handle detached mid-write is marked close_pending and closed by the render
 * thread immediately upon returning from the blocking I/O call. */
static inline void xr_audio_render_bump_epoch_locked(struct xr_audio_stream *s) {
    if (!s) return;
    s->render_epoch++;
    if (s->render_epoch == 0u) s->render_epoch = 1u;
}

static void *xr_audio_detach_stream_pcm_locked(struct xr_audio_stream *s) {
    if (!s) return NULL;
    void *old = s->tinyalsa_pcm;
    s->tinyalsa_pcm = NULL;
    if (!old) return NULL;
    if (s->render_inflight && s->render_io_pcm == old) {
        s->render_io_pcm_close_pending = true;
        return NULL;
    }
    return old;
}

static int xr_audio_detach_stream_usb_fd_locked(struct xr_audio_stream *s) {
    if (!s) return -1;
    int old = s->usb_dac_fd;
    s->usb_dac_fd = -1;
    if (old < 0) return -1;
    if (s->render_inflight && s->render_io_usb_fd == old) {
        __atomic_store_n(&s->render_io_usb_fd_close_pending, true, __ATOMIC_RELEASE);
        return -1;
    }
    return old;
}

static int xr_audio_render_pcm_writei_locked(struct xr_audio_ctx *ctx,
                                             struct xr_audio_stream *s,
                                             const void *data,
                                             unsigned int frames,
                                             int *out_errno,
                                             bool *out_retired) {
    if (out_errno) *out_errno = 0;
    if (out_retired) *out_retired = false;
    void *io_pcm = s->tinyalsa_pcm;
    int (*fn_writei)(void *, const void *, unsigned int) = ctx->fn_pcm_writei;
    int (*fn_close)(void *) = ctx->fn_pcm_close;
    if (!io_pcm || !fn_writei) {
        if (out_errno) *out_errno = ENODEV;
        return -ENODEV;
    }
    if (__atomic_load_n(&ctx->render_io_abort_all, __ATOMIC_ACQUIRE) ||
        __atomic_load_n(&s->render_io_abort, __ATOMIC_ACQUIRE)) {
        if (out_errno) *out_errno = EPIPE;
        return -EPIPE;
    }
    bool io_is_card0 = (!xr_stream_uses_usb_out(s) && s->pcm_device_id < XR_AUDIO_PLAYBACK_FE_SLOTS);
    uint32_t io_card0_dev = s->pcm_device_id;
    s->render_io_pcm = io_pcm;
    s->render_io_pcm_close_pending = false;
    s->render_io_is_card0 = io_is_card0;
    s->render_io_card0_dev = io_card0_dev;
    pthread_mutex_unlock(&ctx->stream_lock);

    errno = 0;
    int wrc = fn_writei(io_pcm, data, frames);
    int werr = errno;

    pthread_mutex_lock(&ctx->stream_lock);
    while (s->render_io_pin_cnt > 0u) {
        pthread_cond_wait(&ctx->render_inflight_cv, &ctx->stream_lock);
    }
    bool retired = s->render_io_pcm_close_pending;
    s->render_io_pcm = NULL;
    s->render_io_pcm_close_pending = false;
    if (retired && fn_close) {
        pthread_mutex_unlock(&ctx->stream_lock);
        (void)fn_close(io_pcm);
        pthread_mutex_lock(&ctx->stream_lock);
    }
    s->render_io_is_card0 = false;
    s->render_io_card0_dev = 0u;
    if (out_errno) *out_errno = werr;
    if (out_retired) *out_retired = retired;
    return wrc;
}

static int xr_audio_render_pcm_prepare_locked(struct xr_audio_ctx *ctx,
                                              struct xr_audio_stream *s,
                                              bool *out_retired) {
    if (out_retired) *out_retired = false;
    void *io_pcm = s->tinyalsa_pcm;
    int (*fn_prepare)(void *) = ctx->fn_pcm_prepare;
    int (*fn_close)(void *) = ctx->fn_pcm_close;
    if (!io_pcm || !fn_prepare) return -ENODEV;
    if (__atomic_load_n(&ctx->render_io_abort_all, __ATOMIC_ACQUIRE) ||
        __atomic_load_n(&s->render_io_abort, __ATOMIC_ACQUIRE)) {
        return -EPIPE;
    }
    bool io_is_card0 = (!xr_stream_uses_usb_out(s) && s->pcm_device_id < XR_AUDIO_PLAYBACK_FE_SLOTS);
    uint32_t io_card0_dev = s->pcm_device_id;
    s->render_io_pcm = io_pcm;
    s->render_io_pcm_close_pending = false;
    s->render_io_is_card0 = io_is_card0;
    s->render_io_card0_dev = io_card0_dev;
    pthread_mutex_unlock(&ctx->stream_lock);

    int prc = fn_prepare(io_pcm);

    pthread_mutex_lock(&ctx->stream_lock);
    while (s->render_io_pin_cnt > 0u) {
        pthread_cond_wait(&ctx->render_inflight_cv, &ctx->stream_lock);
    }
    bool retired = s->render_io_pcm_close_pending;
    s->render_io_pcm = NULL;
    s->render_io_pcm_close_pending = false;
    if (retired && fn_close) {
        pthread_mutex_unlock(&ctx->stream_lock);
        (void)fn_close(io_pcm);
        pthread_mutex_lock(&ctx->stream_lock);
    }
    s->render_io_is_card0 = false;
    s->render_io_card0_dev = 0u;
    if (out_retired) *out_retired = retired;
    return prc;
}

static int xr_audio_render_usb_write_locked(struct xr_audio_ctx *ctx,
                                            struct xr_audio_stream *s,
                                            const void *data,
                                            uint32_t frames,
                                            uint32_t bpf,
                                            uint32_t *out_written,
                                            bool *out_retired) {
    if (out_written) *out_written = 0u;
    if (out_retired) *out_retired = false;
    int io_fd = s->usb_dac_fd;
    if (io_fd < 0) return -EBADF;
    if (__atomic_load_n(&ctx->render_io_abort_all, __ATOMIC_ACQUIRE) ||
        __atomic_load_n(&s->render_io_abort, __ATOMIC_ACQUIRE)) {
        return -EPIPE;
    }
    s->render_io_usb_fd = io_fd;
    __atomic_store_n(&s->render_io_usb_fd_close_pending, false, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&ctx->stream_lock);

    uint32_t wrote_now = 0u;
    int irc = xr_audio_usb_write_frames_ex(ctx, io_fd, data, frames, bpf,
                                           &s->render_io_usb_fd_close_pending,
                                           &wrote_now);

    pthread_mutex_lock(&ctx->stream_lock);
    while (s->render_io_pin_cnt > 0u) {
        pthread_cond_wait(&ctx->render_inflight_cv, &ctx->stream_lock);
    }
    bool retired = __atomic_load_n(&s->render_io_usb_fd_close_pending, __ATOMIC_ACQUIRE);
    s->render_io_usb_fd = -1;
    __atomic_store_n(&s->render_io_usb_fd_close_pending, false, __ATOMIC_RELEASE);
    if (retired) {
        pthread_mutex_unlock(&ctx->stream_lock);
        close(io_fd);
        pthread_mutex_lock(&ctx->stream_lock);
    }
    if (out_written) *out_written = wrote_now;
    if (out_retired) *out_retired = retired;
    return irc;
}

static bool xr_usb_pcm_dev_exists(const char *sysroot, int32_t card_idx) {
    if (card_idx < 1 || card_idx > 31) return false;
    char dev_path[PATH_MAX];
    int pn = 0;
    if (!sysroot || !sysroot[0] || strcmp(sysroot, "/") == 0) {
        pn = snprintf(dev_path, sizeof(dev_path), "/dev/snd/pcmC%dD0p", card_idx);
    } else {
        size_t slen = strlen(sysroot);
        while (slen > 1u && sysroot[slen - 1u] == '/') slen--;
        pn = snprintf(dev_path, sizeof(dev_path), "%.*s/dev/snd/pcmC%dD0p", (int)slen, sysroot, card_idx);
    }
    if (pn <= 0 || (size_t)pn >= sizeof(dev_path)) return false;
    struct stat st;
    return (lstat(dev_path, &st) == 0 && !S_ISLNK(st.st_mode));
}

static inline uint64_t xr_ring_advance_read_monotonic(struct dijun_audio_shm_ring *ring, uint64_t target_rd) {
    uint64_t cur = __atomic_load_n(&ring->read_frames, __ATOMIC_ACQUIRE);
    if (target_rd > cur) {
        __atomic_store_n(&ring->read_frames, target_rd, __ATOMIC_RELEASE);
        return target_rd;
    }
    return cur;
}

/* GAP-L3-P0-4 / R3.5.6-C: Live render stream migration helpers & atomic USB detach/fallback. */
static void xr_audio_detach_dead_usb_stream(struct xr_audio_ctx *ctx,
                                            struct xr_audio_stream *s,
                                            bool mark_usb_gone) {
    if (!ctx || !s) return;
    int32_t old_card = s->usb_dac_card_idx;
    xr_audio_render_bump_epoch_locked(s);
    {
        void *old_pcm = xr_audio_detach_stream_pcm_locked(s);
        if (old_pcm && ctx->fn_pcm_close) ctx->fn_pcm_close(old_pcm);
    }
    {
        int old_fd = xr_audio_detach_stream_usb_fd_locked(s);
        if (old_fd >= 0) close(old_fd);
    }
    bool was_dsd = xr_audio_stream_forbid_card0_fallback(s);
    s->bit_perfect_active = false;
    s->bp_preroute_drain_pending = false;
    s->usb_dac_card_idx = -1;
    s->usb_dac_alsa_fmt = DIJUN_ALSA_FMT_S16_LE;
    s->first_write_logged = false;
    /* P0-1 (R2): Preserve DSD sticky flags & dop_dsd_rate until stream close so neither
     * subsequent Sidecar commit_render() frames nor VDI Ring 3 can ever route 1-bit DSD
     * bitstream onto card0 speakers! */
    if (!was_dsd) {
        s->dop_dsd_rate = 0u;
        s->stream_flags &= ~(DIJUN_AUDIO_FLAG_USB_BIT_PERFECT |
                             DIJUN_AUDIO_FLAG_USB_DOP_DSD |
                             DIJUN_AUDIO_FLAG_USB_NATIVE_DSD);
        if (s->ring) {
            __atomic_fetch_and(&s->ring->stream_flags,
                               ~(DIJUN_AUDIO_FLAG_USB_BIT_PERFECT |
                                 DIJUN_AUDIO_FLAG_USB_DOP_DSD |
                                 DIJUN_AUDIO_FLAG_USB_NATIVE_DSD),
                               __ATOMIC_RELEASE);
        }
    } else {
        s->stream_flags &= ~DIJUN_AUDIO_FLAG_USB_BIT_PERFECT;
        if (s->ring) {
            __atomic_fetch_and(&s->ring->stream_flags,
                               ~DIJUN_AUDIO_FLAG_USB_BIT_PERFECT,
                               __ATOMIC_RELEASE);
        }
    }
    if (mark_usb_gone) {
        pthread_mutex_lock(&ctx->profile_lock);
        ctx->usb_dac_caps.connected = false;
        ctx->usb_dac_caps.card_idx = -1;
        pthread_mutex_unlock(&ctx->profile_lock);
        ctx->usb_mixer_logged_card = -1;
    }
    xr_clear_active_dac_plan_if_idle(ctx, s);
    xr_audio_write_runtime_state(ctx);
    bridge_diag_logf("usb_stream_detached sid=%u old_card=%d bp=0 gone=%d",
                     s->stream_id, old_card, (int)mark_usb_gone);
}

/* ---------------------------------------------------------------------------------------------
 * R3.5.7-C unified pop guard (3b): shared mute protection for EVERY output handle change
 * (deferred/sync migrate to USB, migrate back to card0, inline unplug fallback, sync SET_ROUTE,
 * and Ring 3 recovery open_stream):
 *   1. zero SpatialDap builtin IIR/xtalk history and speaker DSP filter/limiter memories;
 *   2. queue digital-zero pre-roll (40ms speaker/earpiece, 30ms USB/DP) on the active handle;
 *   3. arm a >=30ms linear fade-in from gain 0.0 -> 1.0 (with 1ms speaker lookahead zero-hold).
 * Native DSD and DoP DSD streams are excluded entirely (fail-closed, never fed PCM zeros/ramps).
 * --------------------------------------------------------------------------------------------- */
static _Alignas(8) const uint8_t k_xr_pop_guard_zero[8192];

static uint32_t xr_audio_pop_guard_preroll_ms_for_route(uint32_t route_id) {
    return (route_id == DIJUN_AUDIO_ROUTE_SPEAKER || route_id == DIJUN_AUDIO_ROUTE_EARPIECE)
               ? XR_AUDIO_POP_GUARD_PREROLL_SPK_MS
               : XR_AUDIO_POP_GUARD_PREROLL_USB_MS;
}

static void xr_audio_pop_guard_reset_spatial_dap_locked(struct xr_audio_ctx *ctx, uint32_t sr) {
    if (!ctx) return;
    if (sr < 8000u || sr > 192000u) sr = 48000u;
    xr_spatial_dap_reset_filters(&ctx->spatial_dap, sr);
    ctx->stat_pop_guard_spatial_dap_resets++;
}

static void xr_audio_arm_pop_guard_locked(struct xr_audio_ctx *ctx, struct xr_audio_stream *s,
                                          uint32_t preroll_ms, uint32_t target_route,
                                          bool reset_spatial_dap) {
    if (!ctx || !s || !s->in_use || s->is_capture) return;
    if (xr_audio_is_dsd_stream(s)) {
        s->pop_guard_preroll_frames = 0u;
        s->pop_guard_ramp_hold_frames = 0u;
        return;
    }
    uint32_t sr = s->hw_sample_rate ? s->hw_sample_rate : s->sample_rate;
    if (sr < 8000u || sr > 384000u) sr = 48000u;
    if (reset_spatial_dap) {
        xr_audio_pop_guard_reset_spatial_dap_locked(ctx, sr);
    }
    s->limiter_env_gain = 1.0f;
    dijun_spk_dsp_reset(&s->spk_dsp, sr, s->channels);
    pthread_mutex_lock(&ctx->profile_lock);
    uint32_t fade_ms = ctx->profile.headset_mute_ramp_ms;
    pthread_mutex_unlock(&ctx->profile_lock);
    if (fade_ms < XR_AUDIO_POP_GUARD_FADE_MS) fade_ms = XR_AUDIO_POP_GUARD_FADE_MS;
    if (fade_ms > 100u) fade_ms = 100u;
    s->spk_dsp.mute_ramp.gain = 0.0f;
    dijun_mute_ramp_trigger(&s->spk_dsp.mute_ramp, false, fade_ms, sr);
    if (preroll_ms > 100u) preroll_ms = 100u;
    s->pop_guard_preroll_frames = (uint32_t)(((uint64_t)sr * (uint64_t)preroll_ms) / 1000ull);
    s->pop_guard_ramp_hold_frames =
        ((target_route == DIJUN_AUDIO_ROUTE_SPEAKER || target_route == DIJUN_AUDIO_ROUTE_DP_AUX) &&
         !s->bit_perfect_active && !s->dp_bit_exact_active)
            ? s->spk_dsp.la_len
            : 0u;
    s->pop_guard_fade_ms = fade_ms;
    s->pop_guard_last_preroll_ms = preroll_ms;
    s->pop_guard_arms++;
    ctx->stat_pop_guard_arms++;
}

/* Format-aware linear fade-in for PATH A (USB bit-perfect) and PATH A2 (DP bit-exact) PCM
 * transition windows ONLY. Steady-state frames (rem_frames == 0 && gain >= 0.9999f) return
 * immediately without touching a single byte, preserving 100% bit-exact CRC32 passthrough.
 * Uses unsigned byte assembly to avoid signed-shift UB across S16_LE/S24_3LE/S24_LE/S32_LE. */
static void xr_audio_apply_mute_ramp_pcm_wire(struct dijun_mute_ramp_state *mr,
                                              uint8_t *raw,
                                              uint32_t frames,
                                              uint32_t channels,
                                              uint32_t bytes_per_frame,
                                              uint32_t sample_fmt) {
    if (!mr || !raw || frames == 0u || channels == 0u || bytes_per_frame == 0u) return;
    if (mr->rem_frames == 0u && mr->gain >= 0.9999f) return;
    if (mr->rem_frames == 0u && mr->gain <= 0.0001f) {
        memset(raw, 0, (size_t)frames * bytes_per_frame);
        return;
    }
    uint32_t bps = bytes_per_frame / channels;
    if (bps == 2u && sample_fmt == DIJUN_ALSA_FMT_S16_LE) {
        dijun_mute_ramp_apply_s16(mr, (int16_t *)raw, frames, channels);
        return;
    }
    if (bps != 2u && bps != 3u && bps != 4u) return;

    for (uint32_t f = 0u; f < frames; f++) {
        if (mr->rem_frames > 0u) {
            mr->gain += mr->step;
            mr->rem_frames--;
            if (mr->rem_frames == 0u) mr->gain = mr->target;
            if (mr->gain < 0.0f) mr->gain = 0.0f;
            if (mr->gain > 1.0f) mr->gain = 1.0f;
        }
        double g = (double)mr->gain;
        uint8_t *fr = raw + (size_t)f * bytes_per_frame;
        for (uint32_t c = 0u; c < channels; c++) {
            uint8_t *p = fr + (size_t)c * bps;
            if (bps == 2u) {
                uint16_t u16 = (uint16_t)p[0] | ((uint16_t)p[1] << 8u);
                int16_t sv = 0;
                memcpy(&sv, &u16, sizeof(sv));
                double v = (double)sv * g;
                int32_t vi = (int32_t)(v >= 0.0 ? (v + 0.5) : (v - 0.5));
                if (vi > 32767) vi = 32767;
                if (vi < -32768) vi = -32768;
                uint16_t out_u16 = (uint16_t)(int16_t)vi;
                p[0] = (uint8_t)(out_u16 & 0xFFu);
                p[1] = (uint8_t)((out_u16 >> 8u) & 0xFFu);
            } else if (bps == 3u) {
                uint32_t u24 = (uint32_t)p[0] | ((uint32_t)p[1] << 8u) | ((uint32_t)p[2] << 16u);
                uint32_t u32_ext = (u24 & 0x800000u) ? (u24 | 0xFF000000u) : u24;
                int32_t sv = 0;
                memcpy(&sv, &u32_ext, sizeof(sv));
                double v = (double)sv * g;
                int32_t vi = (int32_t)(v >= 0.0 ? (v + 0.5) : (v - 0.5));
                if (vi > 8388607) vi = 8388607;
                if (vi < -8388608) vi = -8388608;
                uint32_t out_u32 = 0u;
                memcpy(&out_u32, &vi, sizeof(out_u32));
                p[0] = (uint8_t)(out_u32 & 0xFFu);
                p[1] = (uint8_t)((out_u32 >> 8u) & 0xFFu);
                p[2] = (uint8_t)((out_u32 >> 16u) & 0xFFu);
            } else if (sample_fmt == DIJUN_ALSA_FMT_S24_LE) {
                uint32_t u32 = (uint32_t)p[0] | ((uint32_t)p[1] << 8u) |
                               ((uint32_t)p[2] << 16u) | ((uint32_t)p[3] << 24u);
                uint32_t u24 = u32 & 0xFFFFFFu;
                uint32_t u32_ext = (u24 & 0x800000u) ? (u24 | 0xFF000000u) : u24;
                int32_t sv = 0;
                memcpy(&sv, &u32_ext, sizeof(sv));
                double v = (double)sv * g;
                int32_t vi = (int32_t)(v >= 0.0 ? (v + 0.5) : (v - 0.5));
                if (vi > 8388607) vi = 8388607;
                if (vi < -8388608) vi = -8388608;
                uint32_t out_u32 = 0u;
                memcpy(&out_u32, &vi, sizeof(out_u32));
                p[0] = (uint8_t)(out_u32 & 0xFFu);
                p[1] = (uint8_t)((out_u32 >> 8u) & 0xFFu);
                p[2] = (uint8_t)((out_u32 >> 16u) & 0xFFu);
                p[3] = (uint8_t)((out_u32 >> 24u) & 0xFFu);
            } else {
                uint32_t u32 = (uint32_t)p[0] | ((uint32_t)p[1] << 8u) |
                               ((uint32_t)p[2] << 16u) | ((uint32_t)p[3] << 24u);
                int32_t sv = 0;
                memcpy(&sv, &u32, sizeof(sv));
                double v = (double)sv * g;
                double vr = (v >= 0.0) ? (v + 0.5) : (v - 0.5);
                if (vr > 2147483647.0) vr = 2147483647.0;
                if (vr < -2147483648.0) vr = -2147483648.0;
                int32_t vi = (int32_t)(int64_t)vr;
                uint32_t out_u32 = 0u;
                memcpy(&out_u32, &vi, sizeof(out_u32));
                p[0] = (uint8_t)(out_u32 & 0xFFu);
                p[1] = (uint8_t)((out_u32 >> 8u) & 0xFFu);
                p[2] = (uint8_t)((out_u32 >> 16u) & 0xFFu);
                p[3] = (uint8_t)((out_u32 >> 24u) & 0xFFu);
            }
        }
    }
}

/* Emit queued digital-zero pre-roll in the active handle's exact wire format (with 1x -EPIPE
 * PREPARE recovery). Hard write errors break cleanly so the following real write triggers the
 * normal unplug fallback. Returns frames emitted. */
static uint32_t xr_audio_write_raw_silence_locked(struct xr_audio_ctx *ctx,
                                                  void *pcm, int usb_fd,
                                                  uint32_t frames, uint32_t bpf) {
    if (!ctx || frames == 0u || bpf == 0u || bpf > 32u) return 0u;
    uint32_t max_chunk = (uint32_t)(sizeof(k_xr_pop_guard_zero) / bpf);
    if (max_chunk == 0u) return 0u;
    uint32_t left = frames;
    uint32_t emitted = 0u;
    while (left > 0u) {
        uint32_t n = (left < max_chunk) ? left : max_chunk;
        if (usb_fd >= 0) {
            uint32_t wrote_pre = 0u;
            int irc = xr_audio_usb_write_frames_locked(ctx, usb_fd, k_xr_pop_guard_zero, n, bpf, &wrote_pre);
            if (irc < 0) {
                emitted += wrote_pre;
                break;
            }
        } else if (pcm && ctx->fn_pcm_writei) {
            errno = 0;
            int wrc = ctx->fn_pcm_writei(pcm, k_xr_pop_guard_zero, n);
            if (wrc < 0 && ctx->fn_pcm_prepare && (wrc == -EPIPE || errno == EPIPE)) {
                (void)ctx->fn_pcm_prepare(pcm);
                errno = 0;
                wrc = ctx->fn_pcm_writei(pcm, k_xr_pop_guard_zero, n);
            }
            if (wrc < 0) break;
        } else {
            break;
        }
        emitted += n;
        left -= n;
    }
    return emitted;
}

static uint32_t xr_audio_emit_pop_guard_preroll_ex(struct xr_audio_ctx *ctx,
                                                   struct xr_audio_stream *s,
                                                   bool allow_unlock) {
    if (!ctx || !s || s->pop_guard_preroll_frames == 0u) return 0u;
    uint32_t left = s->pop_guard_preroll_frames;
    s->pop_guard_preroll_frames = 0u;
    if (xr_audio_is_dsd_stream(s) || s->is_capture) return 0u;
    uint32_t out_bpf;
    if (s->bit_perfect_active || s->dp_bit_exact_active) {
        out_bpf = s->bytes_per_frame;
    } else if (s->usb_dac_card_idx >= 1 &&
               (s->usb_dac_alsa_fmt == DIJUN_ALSA_FMT_S32_LE ||
                s->usb_dac_alsa_fmt == DIJUN_ALSA_FMT_S24_LE)) {
        out_bpf = s->channels * 4u;
    } else if (s->usb_dac_card_idx >= 1 && s->usb_dac_alsa_fmt == DIJUN_ALSA_FMT_S24_3LE) {
        out_bpf = s->channels * 3u;
    } else {
        out_bpf = s->channels * 2u;
    }
    if (out_bpf == 0u || out_bpf > 32u) return 0u;
    uint32_t max_chunk = (uint32_t)(sizeof(k_xr_pop_guard_zero) / out_bpf);
    if (max_chunk == 0u) return 0u;
    uint32_t my_epoch = s->render_epoch;
    uint32_t emitted = 0u;
    bool fenced = false;
    while (left > 0u) {
        uint32_t n = (left < max_chunk) ? left : max_chunk;
        if (s->usb_dac_fd >= 0) {
            uint32_t wrote_pre = 0u;
            int irc;
            if (allow_unlock && s->render_inflight) {
                bool retired = false;
                irc = xr_audio_render_usb_write_locked(ctx, s, k_xr_pop_guard_zero, n, out_bpf,
                                                       &wrote_pre, &retired);
                if (retired || !s->in_use || !__atomic_load_n(&s->running, __ATOMIC_ACQUIRE) ||
                    s->render_epoch != my_epoch) {
                    emitted += wrote_pre;
                    fenced = true;
                    break;
                }
            } else {
                irc = xr_audio_usb_write_frames_locked(ctx, s->usb_dac_fd,
                                                       k_xr_pop_guard_zero, n, out_bpf, &wrote_pre);
            }
            if (irc < 0) {
                emitted += wrote_pre;
                break;
            }
        } else if (s->tinyalsa_pcm && ctx->fn_pcm_writei) {
            int wrc;
            int werr = 0;
            if (allow_unlock && s->render_inflight) {
                bool retired = false;
                wrc = xr_audio_render_pcm_writei_locked(ctx, s, k_xr_pop_guard_zero, n, &werr, &retired);
                if (retired || !s->in_use || !__atomic_load_n(&s->running, __ATOMIC_ACQUIRE) ||
                    s->render_epoch != my_epoch) {
                    fenced = true;
                    break;
                }
                if (wrc < 0 && ctx->fn_pcm_prepare && (wrc == -EPIPE || werr == EPIPE)) {
                    (void)xr_audio_render_pcm_prepare_locked(ctx, s, &retired);
                    if (retired || !s->in_use || !__atomic_load_n(&s->running, __ATOMIC_ACQUIRE) ||
                        s->render_epoch != my_epoch) {
                        fenced = true;
                        break;
                    }
                    wrc = xr_audio_render_pcm_writei_locked(ctx, s, k_xr_pop_guard_zero, n, &werr, &retired);
                    if (retired || !s->in_use || !__atomic_load_n(&s->running, __ATOMIC_ACQUIRE) ||
                        s->render_epoch != my_epoch) {
                        fenced = true;
                        break;
                    }
                }
            } else {
                errno = 0;
                wrc = ctx->fn_pcm_writei(s->tinyalsa_pcm, k_xr_pop_guard_zero, n);
                if (wrc < 0 && ctx->fn_pcm_prepare && (wrc == -EPIPE || errno == EPIPE)) {
                    (void)ctx->fn_pcm_prepare(s->tinyalsa_pcm);
                    errno = 0;
                    wrc = ctx->fn_pcm_writei(s->tinyalsa_pcm, k_xr_pop_guard_zero, n);
                }
            }
            if (wrc < 0) break;
        } else if (!ctx->mock_mode) {
            break;
        }
        emitted += n;
        left -= n;
    }
    s->pop_guard_preroll_emitted += emitted;
    ctx->stat_pop_guard_preroll_frames += emitted;
    if (!fenced && emitted > 0u && ctx->spk_amp_soft_pending &&
        s->in_use && !xr_stream_uses_usb_out(s) &&
        __atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_SPEAKER) {
        xr_audio_ramp_speaker_amp_locked(ctx);
    }
    return emitted;
}

static uint32_t xr_audio_emit_pop_guard_preroll_locked(struct xr_audio_ctx *ctx,
                                                       struct xr_audio_stream *s) {
    return xr_audio_emit_pop_guard_preroll_ex(ctx, s, false);
}

/* R8-r6 P1-06: Unlocked 1-period silence drain for non-DSD bit-perfect USB streams
 * (caller must hold stream_lock with s->render_inflight == true). */
static void xr_audio_write_bp_zero_period_locked(struct xr_audio_ctx *ctx,
                                                 struct xr_audio_stream *s,
                                                 uint32_t my_epoch) {
    if (!ctx || !s || ctx->mock_mode || !s->render_inflight) return;
    uint32_t z_bpf = s->bytes_per_frame;
    if (z_bpf == 0u || z_bpf > sizeof(k_xr_pop_guard_zero)) return;
    uint32_t sr = s->hw_sample_rate ? s->hw_sample_rate : s->sample_rate;
    uint32_t pframes = sr / 50u;
    if (pframes < 64u) pframes = 64u;
    if (pframes > 16384u) pframes = 16384u;
    uint32_t max_z = (uint32_t)(sizeof(k_xr_pop_guard_zero) / z_bpf);
    uint32_t left = pframes;
    while (left > 0u && max_z > 0u) {
        uint32_t zn = (left < max_z) ? left : max_z;
        bool retired = false;
        int rc = -ENODEV;
        if (s->usb_dac_fd >= 0) {
            uint32_t wrote_now = 0u;
            rc = xr_audio_render_usb_write_locked(ctx, s, k_xr_pop_guard_zero, zn, z_bpf,
                                                  &wrote_now, &retired);
        } else if (s->tinyalsa_pcm && ctx->fn_pcm_writei) {
            int zerr = 0;
            rc = xr_audio_render_pcm_writei_locked(ctx, s, k_xr_pop_guard_zero, zn, &zerr, &retired);
        }
        if (retired || !s->in_use || !__atomic_load_n(&s->running, __ATOMIC_ACQUIRE) ||
            s->paused || s->render_epoch != my_epoch || rc < 0) {
            break;
        }
        left -= zn;
    }
}

/* Close the USB output handles of a stream FIRST (null-before-close), retaining usb_dac_card_idx
 * so xr_audio_migrate_render_stream_to_card0() still recognizes it as a USB stream. */
static void xr_audio_close_usb_out_handles_locked(struct xr_audio_ctx *ctx, struct xr_audio_stream *s) {
    if (!ctx || !s || !xr_stream_uses_usb_out(s)) return;
    xr_audio_render_bump_epoch_locked(s);
    {
        void *old_pcm = xr_audio_detach_stream_pcm_locked(s);
        if (old_pcm && ctx->fn_pcm_close) ctx->fn_pcm_close(old_pcm);
    }
    {
        int old_fd = xr_audio_detach_stream_usb_fd_locked(s);
        if (old_fd >= 0) close(old_fd);
    }
}

/* R4-A2 (R4-10 Fix 2): Sanitize external USB card (card_idx >= 1) ALSA mixer before PCM open:
 *   - Enumerate all mixer controls via libtinyalsav2 (logging name + initial value on first attach);
 *   - Mute/zero all loopback/noise controls: Sidetone, Mic/Mic1/DMIC Playback, Monitor, Loopback,
 *     Auto Gain / AGC (never touching Capture controls or "Dynamic" output names);
 *   - Unmute and normalize ONLY genuine main output playback Switches & Volumes (PCM / Headset /
 *     Headphone / DAC / Master / Speaker / HP) to 85% anti-clipping baseline, strictly excluding
 *     Channel Map, Loudness, Bass/Mid/Treble/EQ, Delay, Auto-Mute, Capture, and Filter controls;
 *   - 100% Fail-Soft when mixer_open returns NULL, control count is 0, or tinyalsa symbols are absent. */
static bool xr_str_has_alpha_tok_ci(const char *hay, const char *tok) {
    if (!hay || !tok || !tok[0]) return false;
    size_t tlen = strlen(tok);
    for (const char *p = hay; *p; p++) {
        if (p > hay && isalpha((unsigned char)p[-1])) continue;
        size_t i = 0u;
        while (i < tlen && p[i] != '\0' &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)tok[i])) {
            i++;
        }
        if (i == tlen && !isalpha((unsigned char)p[tlen])) return true;
    }
    return false;
}

static bool xr_usb_mixer_has_mic_tok(const char *name) {
    return xr_str_has_alpha_tok_ci(name, "mic") ||
           xr_str_icontains(name, "microphone") ||
           xr_str_has_alpha_tok_ci(name, "dmic") ||
           xr_str_has_alpha_tok_ci(name, "amic");
}

static bool xr_usb_mixer_is_noise_ctl(const char *name) {
    if (!name || !name[0]) return false;
    if (xr_str_icontains(name, "sidetone")) return true;
    if (xr_usb_mixer_has_mic_tok(name) && xr_str_icontains(name, "playback")) return true;
    if (xr_str_icontains(name, "monitor")) return true;
    if (xr_str_icontains(name, "loopback")) return true;
    if (xr_str_icontains(name, "auto gain") || xr_str_has_token_ci(name, "agc")) return true;
    return false;
}

static bool xr_usb_mixer_is_main_output_ctl(const char *name, int ctype) {
    if (!name || !name[0]) return false;
    if (xr_usb_mixer_is_noise_ctl(name)) return false;
    if (xr_str_icontains(name, "capture") || xr_usb_mixer_has_mic_tok(name) ||
        xr_str_icontains(name, "input") || xr_str_icontains(name, "filter") ||
        xr_str_icontains(name, "de-emphasis") || xr_str_icontains(name, "deemphasis") ||
        xr_str_icontains(name, "clock") || xr_str_icontains(name, "boost") ||
        xr_str_icontains(name, "channel map") || xr_str_icontains(name, "chmap") ||
        xr_str_icontains(name, "loudness") || xr_str_icontains(name, "bass") ||
        xr_str_icontains(name, "treble") || xr_str_has_alpha_tok_ci(name, "mid") ||
        xr_str_icontains(name, "equalizer") || xr_str_has_alpha_tok_ci(name, "eq") ||
        xr_str_icontains(name, "delay") || xr_str_icontains(name, "pitch") ||
        xr_str_icontains(name, "rate") || xr_str_icontains(name, "phase") ||
        xr_str_icontains(name, "invert") || xr_str_icontains(name, "mute") ||
        xr_str_icontains(name, "auto") || xr_str_icontains(name, "feedback") ||
        xr_str_icontains(name, "tone") || xr_str_icontains(name, "balance") ||
        xr_str_icontains(name, "effect") || xr_str_icontains(name, "surround") ||
        xr_str_icontains(name, "spatial") || xr_str_has_token_ci(name, "3d")) {
        return false;
    }
    bool match_dev = xr_str_has_alpha_tok_ci(name, "pcm") ||
                     xr_str_icontains(name, "headset") ||
                     xr_str_icontains(name, "headphone") ||
                     xr_str_has_alpha_tok_ci(name, "dac") ||
                     xr_str_icontains(name, "master") ||
                     xr_str_icontains(name, "speaker") ||
                     xr_str_has_alpha_tok_ci(name, "hp");
    if (!match_dev) return false;
    if (ctype == XR_MIXER_CTL_TYPE_BOOL) {
        return xr_str_icontains(name, "switch");
    }
    if (ctype == XR_MIXER_CTL_TYPE_INT) {
        return xr_str_icontains(name, "volume") || xr_str_has_alpha_tok_ci(name, "gain");
    }
    return false;
}

static bool xr_usb_mixer_enum_is_off_label(const char *s) {
    if (!s || !s[0]) return false;
    return xr_str_has_alpha_tok_ci(s, "off") ||
           xr_str_has_alpha_tok_ci(s, "mute") ||
           xr_str_has_alpha_tok_ci(s, "muted") ||
           xr_str_has_alpha_tok_ci(s, "disabled") ||
           xr_str_has_alpha_tok_ci(s, "disable") ||
           xr_str_has_alpha_tok_ci(s, "none");
}

#define XR_USB_MIXER_MAX_CTLS      256u
#define XR_USB_MIXER_WARN_MAIN     64u
#define XR_USB_MIXER_MAX_VALS      16u

struct xr_usb_mixer_saved_ctl {
    unsigned int ci;
    int          ctype;
    unsigned int nvals;
    bool         is_main;
    bool         has_range;
    int          rmin;
    int          rmax;
    bool         has_saved;
    int          saved_vals[XR_USB_MIXER_MAX_VALS];
};

struct xr_usb_mixer_session {
    void        *mx;
    int32_t      card_idx;
    unsigned int nctls;
    bool         first_log;
    uint32_t     muted_cnt;
    uint32_t     norm_cnt;
    uint32_t     main_cnt;
    uint32_t     saved_cnt;
    uint32_t     saved_cap;
    struct xr_usb_mixer_saved_ctl *saved;
};

/* R4-A2 + R8-r5 Fix 3 + R8-r6 P0-3: Phase 1 (before pcm_open) saves original values of every
 * modified control so open failure rolls back cleanly without permanently muting the card. */
static void xr_usb_mixer_prepare_muted_locked(struct xr_audio_ctx *ctx,
                                              int32_t card_idx,
                                              struct xr_usb_mixer_session *st) {
    if (!st) return;
    memset(st, 0, sizeof(*st));
    st->card_idx = card_idx;
    if (!ctx || card_idx < 1 || ctx->mock_mode) return;
    if (!ctx->fn_mixer_open || !ctx->fn_mixer_close) return;

    void *mx = ctx->fn_mixer_open((unsigned int)card_idx);
    if (!mx) {
        if (ctx->usb_mixer_logged_card != card_idx) {
            ctx->usb_mixer_logged_card = card_idx;
            bridge_diag_logf("usb_mixer_init card=%d open_none (fail-soft)", card_idx);
        }
        return;
    }
    if (!ctx->fn_mixer_get_num_ctls || !ctx->fn_mixer_get_ctl || !ctx->fn_mixer_ctl_get_name) {
        ctx->fn_mixer_close(mx);
        return;
    }

    unsigned int raw_nctls = ctx->fn_mixer_get_num_ctls(mx);
    unsigned int nctls = (raw_nctls > XR_USB_MIXER_MAX_CTLS) ? XR_USB_MIXER_MAX_CTLS : raw_nctls;
    if (raw_nctls > XR_USB_MIXER_MAX_CTLS) {
        bridge_diag_logf("usb_mixer_warn card=%d raw_nctls=%u clamped_to=%u",
                         card_idx, raw_nctls, nctls);
    }
    if (nctls > 0u) {
        st->saved = (struct xr_usb_mixer_saved_ctl *)calloc(nctls, sizeof(*st->saved));
        if (!st->saved) {
            ctx->fn_mixer_close(mx);
            bridge_diag_logf("usb_mixer_warn card=%d oom nctls=%u (skip mute)", card_idx, nctls);
            return;
        }
        st->saved_cap = nctls;
    }
    bool first_log = (ctx->usb_mixer_logged_card != card_idx);
    uint32_t muted_cnt = 0u;
    uint32_t logged_cnt = 0u;

    for (unsigned int ci = 0u; ci < nctls; ci++) {
        void *ctl = ctx->fn_mixer_get_ctl(mx, ci);
        if (!ctl) continue;
        const char *nm = ctx->fn_mixer_ctl_get_name(ctl);
        if (!nm || !nm[0]) continue;
        int ctype = ctx->fn_mixer_ctl_get_type ? ctx->fn_mixer_ctl_get_type(ctl) : XR_MIXER_CTL_TYPE_UNKNOWN;
        unsigned int nvals = ctx->fn_mixer_ctl_get_num_values ? ctx->fn_mixer_ctl_get_num_values(ctl) : 1u;
        if (nvals == 0u) nvals = 1u;
        if (nvals > XR_USB_MIXER_MAX_VALS) nvals = XR_USB_MIXER_MAX_VALS;
        int orig_vals[XR_USB_MIXER_MAX_VALS];
        memset(orig_vals, 0, sizeof(orig_vals));
        bool has_saved = false;
        if (ctx->fn_mixer_ctl_get_value &&
            (ctype == XR_MIXER_CTL_TYPE_BOOL || ctype == XR_MIXER_CTL_TYPE_INT ||
             ctype == XR_MIXER_CTL_TYPE_ENUM)) {
            has_saved = true;
            for (unsigned int vi = 0u; vi < nvals; vi++) {
                orig_vals[vi] = ctx->fn_mixer_ctl_get_value(ctl, vi);
            }
        }
        int init_val = has_saved ? orig_vals[0] : 0;
        int rmin = 0, rmax = 0;
        bool has_range = false;
        if (ctype == XR_MIXER_CTL_TYPE_INT &&
            ctx->fn_mixer_ctl_get_range_min && ctx->fn_mixer_ctl_get_range_max) {
            rmin = ctx->fn_mixer_ctl_get_range_min(ctl);
            rmax = ctx->fn_mixer_ctl_get_range_max(ctl);
            if (rmax >= rmin) has_range = true;
        }

        const char *act = "keep";
        bool modified = false;
        bool is_main = false;
        if (xr_usb_mixer_is_noise_ctl(nm)) {
            if (ctype == XR_MIXER_CTL_TYPE_BOOL && ctx->fn_mixer_ctl_set_value) {
                bool ok_any = false;
                for (unsigned int vi = 0u; vi < nvals; vi++) {
                    if (ctx->fn_mixer_ctl_set_value(ctl, vi, 0) == 0) ok_any = true;
                }
                if (ok_any) {
                    act = "mute0";
                    muted_cnt++;
                    modified = true;
                } else {
                    act = "err";
                }
            } else if (ctype == XR_MIXER_CTL_TYPE_INT && ctx->fn_mixer_ctl_set_value) {
                int zval = has_range ? rmin : 0;
                bool ok_any = false;
                for (unsigned int vi = 0u; vi < nvals; vi++) {
                    if (ctx->fn_mixer_ctl_set_value(ctl, vi, zval) == 0) ok_any = true;
                }
                if (ok_any) {
                    act = "zero_min";
                    muted_cnt++;
                    modified = true;
                } else {
                    act = "err";
                }
            } else if (ctype == XR_MIXER_CTL_TYPE_ENUM) {
                bool set_ok = false;
                if (ctx->fn_mixer_ctl_get_num_enums && ctx->fn_mixer_ctl_get_enum_string) {
                    unsigned int nenums = ctx->fn_mixer_ctl_get_num_enums(ctl);
                    if (nenums > 64u) nenums = 64u;
                    for (unsigned int ei = 0u; ei < nenums && !set_ok; ei++) {
                        const char *es = ctx->fn_mixer_ctl_get_enum_string(ctl, ei);
                        if (xr_usb_mixer_enum_is_off_label(es)) {
                            if (ctx->fn_mixer_ctl_set_enum_by_string &&
                                ctx->fn_mixer_ctl_set_enum_by_string(ctl, es) == 0) {
                                set_ok = true;
                            } else if (ctx->fn_mixer_ctl_set_value &&
                                       ctx->fn_mixer_ctl_set_value(ctl, 0u, (int)ei) == 0) {
                                set_ok = true;
                            }
                        }
                    }
                }
                if (!set_ok && ctx->fn_mixer_ctl_set_enum_by_string) {
                    static const char *const k_off_names[8] = {
                        "Off", "OFF", "off", "Mute", "MUTE", "Disabled", "Disable", "None"
                    };
                    for (size_t oi = 0u; oi < 8u && !set_ok; oi++) {
                        if (ctx->fn_mixer_ctl_set_enum_by_string(ctl, k_off_names[oi]) == 0) {
                            set_ok = true;
                        }
                    }
                }
                if (!set_ok && ctx->fn_mixer_ctl_set_value) {
                    if (ctx->fn_mixer_ctl_set_value(ctl, 0u, 0) == 0) set_ok = true;
                }
                if (set_ok) {
                    act = "enum_off";
                    muted_cnt++;
                    modified = true;
                } else {
                    act = "err";
                }
            }
        } else if (xr_usb_mixer_is_main_output_ctl(nm, ctype)) {
            if (ctype == XR_MIXER_CTL_TYPE_BOOL && ctx->fn_mixer_ctl_set_value) {
                for (unsigned int vi = 0u; vi < nvals; vi++) {
                    (void)ctx->fn_mixer_ctl_set_value(ctl, vi, 0);
                }
                act = "mute_pre";
                modified = true;
                is_main = true;
            } else if (ctype == XR_MIXER_CTL_TYPE_INT) {
                if (has_range) {
                    if (rmax > rmin && ctx->fn_mixer_ctl_set_value) {
                        for (unsigned int vi = 0u; vi < nvals; vi++) {
                            (void)ctx->fn_mixer_ctl_set_value(ctl, vi, rmin);
                        }
                        act = "min_pre";
                        modified = true;
                        is_main = true;
                    }
                } else if (ctx->fn_mixer_ctl_set_percent) {
                    for (unsigned int vi = 0u; vi < nvals; vi++) {
                        (void)ctx->fn_mixer_ctl_set_percent(ctl, vi, 0);
                    }
                    act = "pct0_pre";
                    modified = true;
                    is_main = true;
                }
            }
        }

        if (modified && st->saved && st->saved_cnt < st->saved_cap) {
            struct xr_usb_mixer_saved_ctl *sc = &st->saved[st->saved_cnt++];
            sc->ci = ci;
            sc->ctype = ctype;
            sc->nvals = nvals;
            sc->is_main = is_main;
            sc->has_range = has_range;
            sc->rmin = rmin;
            sc->rmax = rmax;
            sc->has_saved = has_saved;
            memcpy(sc->saved_vals, orig_vals, sizeof(orig_vals));
            if (is_main) st->main_cnt++;
        }

        if (first_log && logged_cnt < 32u) {
            bridge_diag_logf("usb_mixer card=%d ctl[%u]=%s type=%d n=%u init=%d range=[%d..%d] act=%s",
                             card_idx, ci, nm, ctype, nvals, init_val,
                             has_range ? rmin : 0, has_range ? rmax : 0, act);
            logged_cnt++;
        }
    }

    if (st->main_cnt > XR_USB_MIXER_WARN_MAIN) {
        bridge_diag_logf("usb_mixer_warn card=%d main_ctls=%u (>64)", card_idx, st->main_cnt);
    }

    st->mx = mx;
    st->nctls = nctls;
    st->first_log = first_log;
    st->muted_cnt = muted_cnt;
}

static bool xr_usb_mixer_restore_ctl_locked(struct xr_audio_ctx *ctx, void *mx,
                                            const struct xr_usb_mixer_saved_ctl *sc) {
    if (!ctx || !mx || !sc || !sc->has_saved) return false;
    void *ctl = ctx->fn_mixer_get_ctl(mx, sc->ci);
    if (!ctl) return false;
    bool ok_any = false;
    if (sc->ctype == XR_MIXER_CTL_TYPE_ENUM) {
        if (sc->saved_vals[0] < 0) return false;
        if (ctx->fn_mixer_ctl_get_enum_string && ctx->fn_mixer_ctl_set_enum_by_string) {
            const char *es = ctx->fn_mixer_ctl_get_enum_string(ctl, (unsigned int)sc->saved_vals[0]);
            if (es && ctx->fn_mixer_ctl_set_enum_by_string(ctl, es) == 0) return true;
        }
        if (ctx->fn_mixer_ctl_set_value &&
            ctx->fn_mixer_ctl_set_value(ctl, 0u, sc->saved_vals[0]) == 0) {
            return true;
        }
        return false;
    }
    if (!ctx->fn_mixer_ctl_set_value) return false;
    for (unsigned int vi = 0u; vi < sc->nvals; vi++) {
        int v = sc->saved_vals[vi];
        if (sc->ctype == XR_MIXER_CTL_TYPE_BOOL) {
            if (v < 0) continue;
        } else if (sc->ctype == XR_MIXER_CTL_TYPE_INT) {
            if (sc->has_range ? (v < sc->rmin || v > sc->rmax) : (v < 0)) continue;
        }
        if (ctx->fn_mixer_ctl_set_value(ctl, vi, v) == 0) ok_any = true;
    }
    return ok_any;
}

/* R8-r5 Fix 3 + R8-r6 P0-3: Phase 2 unmutes & ramps main outputs to 85% on success,
 * or rolls back every modified control to its saved original value on failure. */
static void xr_usb_mixer_finish_locked(struct xr_audio_ctx *ctx,
                                       struct xr_usb_mixer_session *st,
                                       bool unmute_and_ramp) {
    if (!st) return;
    if (!ctx || !st->mx) {
        free(st->saved);
        st->saved = NULL;
        st->saved_cnt = 0u;
        st->saved_cap = 0u;
        return;
    }
    if (!unmute_and_ramp) {
        uint32_t restored = 0u;
        for (uint32_t si = 0u; si < st->saved_cnt; si++) {
            const struct xr_usb_mixer_saved_ctl *sc = &st->saved[si];
            if (sc->is_main && sc->ctype == XR_MIXER_CTL_TYPE_INT &&
                xr_usb_mixer_restore_ctl_locked(ctx, st->mx, sc)) {
                restored++;
            }
        }
        for (uint32_t si = 0u; si < st->saved_cnt; si++) {
            const struct xr_usb_mixer_saved_ctl *sc = &st->saved[si];
            if (sc->is_main && sc->ctype == XR_MIXER_CTL_TYPE_BOOL &&
                xr_usb_mixer_restore_ctl_locked(ctx, st->mx, sc)) {
                restored++;
            }
        }
        for (uint32_t si = 0u; si < st->saved_cnt; si++) {
            const struct xr_usb_mixer_saved_ctl *sc = &st->saved[si];
            if (!sc->is_main && xr_usb_mixer_restore_ctl_locked(ctx, st->mx, sc)) {
                restored++;
            }
        }
        ctx->fn_mixer_close(st->mx);
        st->mx = NULL;
        free(st->saved);
        st->saved = NULL;
        st->saved_cnt = 0u;
        st->saved_cap = 0u;
        bridge_diag_logf("usb_mixer_rollback card=%d restored=%u", st->card_idx, restored);
        return;
    }

    uint32_t norm_cnt = 0u;
    if (st->main_cnt > 0u) {
        bool has_int = false;
        for (uint32_t si = 0u; si < st->saved_cnt; si++) {
            const struct xr_usb_mixer_saved_ctl *sc = &st->saved[si];
            if (!sc->is_main) continue;
            if (sc->ctype == XR_MIXER_CTL_TYPE_INT) {
                has_int = true;
                continue;
            }
            void *ctl = ctx->fn_mixer_get_ctl(st->mx, sc->ci);
            if (ctl && ctx->fn_mixer_ctl_set_value) {
                bool ok_any = false;
                for (unsigned int vi = 0u; vi < sc->nvals; vi++) {
                    if (ctx->fn_mixer_ctl_set_value(ctl, vi, 1) == 0) ok_any = true;
                }
                if (ok_any) norm_cnt++;
            }
        }
        if (has_int) {
            bool int_ok[XR_USB_MIXER_MAX_CTLS];
            memset(int_ok, 0, sizeof(int_ok));
            for (uint32_t step = 1u; step <= 4u; step++) {
                for (uint32_t si = 0u; si < st->saved_cnt && si < XR_USB_MIXER_MAX_CTLS; si++) {
                    const struct xr_usb_mixer_saved_ctl *sc = &st->saved[si];
                    if (!sc->is_main || sc->ctype != XR_MIXER_CTL_TYPE_INT) continue;
                    void *ctl = ctx->fn_mixer_get_ctl(st->mx, sc->ci);
                    if (!ctl) continue;
                    if (sc->has_range && sc->rmax > sc->rmin && ctx->fn_mixer_ctl_set_value) {
                        int64_t span = (int64_t)sc->rmax - (int64_t)sc->rmin;
                        int64_t tgt85 = (int64_t)sc->rmin + (span * 85ll + 50ll) / 100ll;
                        int64_t val = (step == 4u)
                                          ? tgt85
                                          : ((int64_t)sc->rmin + ((tgt85 - (int64_t)sc->rmin) * (int64_t)step) / 4ll);
                        if (val < (int64_t)sc->rmin) val = (int64_t)sc->rmin;
                        if (val > (int64_t)sc->rmax) val = (int64_t)sc->rmax;
                        for (unsigned int vi = 0u; vi < sc->nvals; vi++) {
                            if (ctx->fn_mixer_ctl_set_value(ctl, vi, (int)val) == 0) int_ok[si] = true;
                        }
                    } else if (!sc->has_range && ctx->fn_mixer_ctl_set_percent) {
                        int pct = (step == 4u) ? 85 : (int)((85u * step) / 4u);
                        for (unsigned int vi = 0u; vi < sc->nvals; vi++) {
                            if (ctx->fn_mixer_ctl_set_percent(ctl, vi, pct) == 0) int_ok[si] = true;
                        }
                    }
                }
                if (step < 4u && __atomic_load_n(&ctx->route_switch_waiters, __ATOMIC_ACQUIRE) == 0u) {
                    xr_audio_sleep_us(500u);
                }
            }
            for (uint32_t si = 0u; si < st->saved_cnt && si < XR_USB_MIXER_MAX_CTLS; si++) {
                if (int_ok[si]) norm_cnt++;
            }
        }
    }

    ctx->fn_mixer_close(st->mx);
    st->mx = NULL;
    free(st->saved);
    st->saved = NULL;
    st->saved_cnt = 0u;
    st->saved_cap = 0u;
    st->norm_cnt = norm_cnt;
    ctx->stat_usb_mixer_inits++;
    ctx->stat_usb_mixer_muted_ctls += st->muted_cnt;
    ctx->stat_usb_mixer_norm_ctls += norm_cnt;
    if (st->first_log) {
        ctx->usb_mixer_logged_card = st->card_idx;
    }
    bridge_diag_logf("usb_mixer_init card=%d ctls=%u muted=%u norm=%u first=%d",
                     st->card_idx, st->nctls, st->muted_cnt, norm_cnt, st->first_log ? 1 : 0);
}

static int xr_audio_open_usb_out_handle_ex(struct xr_audio_ctx *ctx,
                                           const struct xr_usb_dac_hw_plan *plan,
                                           void **out_pcm, int *out_fd) {
    if (!ctx || !plan || plan->card_idx < 1 || !out_pcm || !out_fd) return -EINVAL;
    *out_pcm = NULL;
    *out_fd = -1;
    if (ctx->mock_mode) return 0;

    int last_err = -ENODEV;
    const char *dac_root = getenv("DIJUN_USB_DAC_SYSROOT");
    if (ctx->fn_pcm_open && ctx->fn_pcm_is_ready &&
        plan->alsa_fmt != DIJUN_ALSA_FMT_DSD_U32_BE) {
        static const unsigned int k_try_pcount[2] = { XR_AUDIO_USB_PCM_PERIOD_COUNT, 4u };
        for (size_t pi = 0u; pi < 2u; pi++) {
            struct tinyalsa_pcm_config ucfg;
            memset(&ucfg, 0, sizeof(ucfg));
            ucfg.channels = plan->channels;
            ucfg.rate = plan->rate_hz;
            ucfg.period_size = plan->rate_hz / 50u;
            if (ucfg.period_size < 64u) ucfg.period_size = 64u;
            ucfg.period_count = k_try_pcount[pi];
            ucfg.format = plan->tinyalsa_fmt;
            errno = 0;
            void *pcm = ctx->fn_pcm_open((unsigned int)plan->card_idx, 0u, TINYALSA_PCM_OUT, &ucfg);
            int saved_err = errno;
            if (pcm && ctx->fn_pcm_is_ready(pcm)) {
                *out_pcm = pcm;
                return 0;
            }
            if (pcm && ctx->fn_pcm_close) ctx->fn_pcm_close(pcm);
            if (saved_err > 0) last_err = -saved_err;
            if (saved_err == ENODEV || saved_err == ENOENT) break;
        }
    }
    int ufd = -1;
    int alsa_rc = xr_usb_dac_alsa_open_hw(dac_root, plan, &ufd);
    if (alsa_rc == 0 && ufd >= 0) {
        *out_fd = ufd;
        return 0;
    }
    if (alsa_rc < 0 && last_err == -ENODEV) last_err = alsa_rc;
    return last_err;
}

static int xr_audio_open_usb_with_mixer_locked(struct xr_audio_ctx *ctx,
                                               const struct xr_usb_dac_caps *caps,
                                               struct xr_usb_dac_hw_plan *plan,
                                               bool bit_perfect,
                                               const struct xr_audio_stream *exclude_stream,
                                               void **out_pcm, int *out_fd,
                                               uint32_t *out_silence_frames) {
    if (out_silence_frames) *out_silence_frames = 0u;
    if (!ctx || !plan || !out_pcm || !out_fd) return -EINVAL;
    *out_pcm = NULL;
    *out_fd = -1;

    struct xr_usb_mixer_session mx_st;
    memset(&mx_st, 0, sizeof(mx_st));
    /* R8-r6 P0-3: Never mute/reset a USB card mixer while another output stream is active on it. */
    bool skip_mixer = xr_has_other_usb_out_stream_on_card(ctx, plan->card_idx, exclude_stream);
    if (!skip_mixer) {
        xr_usb_mixer_prepare_muted_locked(ctx, plan->card_idx, &mx_st);
    }

    int open_rc = xr_audio_open_usb_out_handle_ex(ctx, plan, out_pcm, out_fd);
    if (open_rc != 0 && !bit_perfect && open_rc != -ENODEV && open_rc != -ENOENT) {
        static const uint32_t k_fb_fmts[2] = { DIJUN_ALSA_FMT_S32_LE, DIJUN_ALSA_FMT_S16_LE };
        for (size_t fi = 0u; fi < 2u && open_rc != 0; fi++) {
            if (plan->alsa_fmt == k_fb_fmts[fi]) continue;
            if (caps) {
                uint32_t mask_bit = (k_fb_fmts[fi] == DIJUN_ALSA_FMT_S32_LE)
                                        ? DIJUN_DAC_FMT_S32_LE
                                        : DIJUN_DAC_FMT_S16_LE;
                if ((caps->supported_fmt_mask & mask_bit) == 0u) continue;
            }
            struct xr_usb_dac_hw_plan fb = *plan;
            fb.alsa_fmt = k_fb_fmts[fi];
            if (k_fb_fmts[fi] == DIJUN_ALSA_FMT_S32_LE) {
                fb.bit_width = 32u;
                fb.bytes_per_frame = fb.channels * 4u;
                fb.tinyalsa_fmt = TINYALSA_PCM_FORMAT_S32_LE;
            } else {
                fb.bit_width = 16u;
                fb.bytes_per_frame = fb.channels * 2u;
                fb.tinyalsa_fmt = TINYALSA_PCM_FORMAT_S16_LE;
            }
            int fb_rc = xr_audio_open_usb_out_handle_ex(ctx, &fb, out_pcm, out_fd);
            if (fb_rc == 0) {
                *plan = fb;
                open_rc = 0;
            } else if (fb_rc == -ENODEV || fb_rc == -ENOENT) {
                open_rc = fb_rc;
                break;
            }
        }
    }

    if (open_rc == 0 && mx_st.mx != NULL && mx_st.main_cnt > 0u &&
        plan->alsa_fmt != DIJUN_ALSA_FMT_DSD_U32_BE) {
        uint32_t pframes = plan->rate_hz / 50u;
        if (pframes < 64u) pframes = 64u;
        if (pframes > 16384u) pframes = 16384u;
        uint32_t bpf = plan->bytes_per_frame;
        if (bpf == 0u || bpf > 32u) bpf = plan->channels * 2u;
        uint32_t emitted = xr_audio_write_raw_silence_locked(ctx, *out_pcm, *out_fd, pframes, bpf);
        if (out_silence_frames) *out_silence_frames = emitted;
    }

    if (!skip_mixer) {
        xr_usb_mixer_finish_locked(ctx, &mx_st, (open_rc == 0));
    }
    return open_rc;
}

static bool xr_audio_migrate_render_stream_to_usb(struct xr_audio_ctx *ctx,
                                                  struct xr_audio_stream *s,
                                                  const struct xr_usb_dac_caps *caps) {
    if (!ctx || !s || !s->in_use || s->is_capture || s->dp_bit_exact_active ||
        s->usb_dac_card_idx >= 1 || s->channels < 1u || s->channels > 2u ||
        xr_audio_is_dsd_stream(s) ||
        !caps || !caps->connected || caps->card_idx < 1) {
        return false;
    }
    pthread_mutex_lock(&ctx->profile_lock);
    bool prof_bp = (ctx->profile.usb_dac_bit_perfect != 0u);
    bool prof_dop = (ctx->profile.usb_dac_dop_dsd != 0u);
    pthread_mutex_unlock(&ctx->profile_lock);

    struct xr_usb_dac_hw_plan plan;
    memset(&plan, 0, sizeof(plan));
    plan.card_idx = -1;
    bool enable_bp = false;

    /* Try native Bit-Perfect passthrough only when user/profile enables usb_dac_bit_perfect (P2-2). */
    if (prof_bp) {
        struct xr_usb_dac_hw_plan bp_plan;
        memset(&bp_plan, 0, sizeof(bp_plan));
        bp_plan.card_idx = -1;
        if (xr_usb_dac_plan_hw_params(caps, s->sample_rate, s->channels, s->bit_width,
                                      true, prof_dop, &bp_plan) == 0 &&
            bp_plan.card_idx >= 1 &&
            bp_plan.channels == s->channels &&
            bp_plan.bytes_per_frame == s->bytes_per_frame &&
            bp_plan.bit_width == s->bit_width &&
            bp_plan.rate_hz == s->sample_rate &&
            (s->bit_width == 16u || bp_plan.alsa_fmt == s->ring_sample_fmt)) {
            plan = bp_plan;
            enable_bp = true;
        }
    }
    if (plan.card_idx < 1) {
        if (xr_usb_dac_plan_hw_params(caps, s->sample_rate, s->channels, s->bit_width,
                                      false, false, &plan) != 0 ||
            plan.card_idx < 1) {
            return false;
        }
        enable_bp = false;
    }

    uint32_t old_dev = s->pcm_device_id;
    uint32_t old_hw_sr = s->hw_sample_rate ? s->hw_sample_rate : s->sample_rate;
    bool old_was_deferred = (!s->tinyalsa_pcm && s->usb_dac_fd < 0);
    bool closed_old_early = false;
    bool muted_spk_early = false;
    int saved_b = -1, saved_t = -1;
    bool saved_amp = false;
    bool prev_soft = ctx->spk_amp_soft_pending;
    void *old_pcm_ptr = s->tinyalsa_pcm;
    int old_fd_val = s->usb_dac_fd;
    bool is_incall = (__atomic_load_n(&ctx->call_mode, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_MODE_IN_CALL ||
                      xr_audio_is_aidl_incall_owned(ctx));
    /* R8-r5 Fix 3 + R8-r6 P1-07: Mute speaker amps (only when no sibling speaker stream remains,
     * saving enable state for rollback) and detach card0 BEFORE opening the USB DAC. */
    if (!ctx->mock_mode && xr_usb_pcm_dev_exists(getenv("DIJUN_USB_DAC_SYSROOT"), plan.card_idx)) {
        if (!is_incall && !xr_has_other_card0_speaker_stream(ctx, s)) {
            xr_save_spk_amp_enable_locked(ctx, &saved_b, &saved_t, &saved_amp);
            sync_alsa_out_controls(ctx, DIJUN_AUDIO_ROUTE_USB_HEADSET);
            muted_spk_early = true;
        }
        if (s->tinyalsa_pcm || s->usb_dac_fd >= 0) {
            xr_audio_render_bump_epoch_locked(s);
            void *old_pcm = xr_audio_detach_stream_pcm_locked(s);
            if (old_pcm && ctx->fn_pcm_close) ctx->fn_pcm_close(old_pcm);
            int old_fd = xr_audio_detach_stream_usb_fd_locked(s);
            if (old_fd >= 0) close(old_fd);
            closed_old_early = true;
        }
    }

    void *new_pcm = NULL;
    int new_fd = -1;
    uint32_t usb_open_silence_frames = 0u;
    int mig_open_rc = xr_audio_open_usb_with_mixer_locked(ctx, caps, &plan, enable_bp, s,
                                                          &new_pcm, &new_fd,
                                                          &usb_open_silence_frames);
    if (mig_open_rc != 0) {
        if (muted_spk_early) {
            xr_restore_spk_amp_enable_locked(ctx, saved_b, saved_t, saved_amp);
            ctx->spk_amp_soft_pending = prev_soft;
        }
        if (closed_old_early && old_fd_val >= 0 && s->render_inflight &&
            s->render_io_usb_fd == old_fd_val &&
            __atomic_load_n(&s->render_io_usb_fd_close_pending, __ATOMIC_ACQUIRE) &&
            s->usb_dac_fd < 0) {
            __atomic_store_n(&s->render_io_usb_fd_close_pending, false, __ATOMIC_RELEASE);
            s->usb_dac_fd = old_fd_val;
        }
        if (closed_old_early && old_pcm_ptr != NULL && s->render_inflight &&
            s->render_io_pcm == old_pcm_ptr && s->render_io_pcm_close_pending &&
            s->tinyalsa_pcm == NULL) {
            /* Reclaim pinned handle directly (stream_lock was never released) to avoid -EBUSY */
            s->render_io_pcm_close_pending = false;
            s->tinyalsa_pcm = old_pcm_ptr;
        } else if (closed_old_early && !old_was_deferred &&
                   old_dev < XR_AUDIO_PLAYBACK_FE_SLOTS && !s->dp_bit_exact_active &&
                   ctx->fn_pcm_open && ctx->fn_pcm_is_ready) {
            uint32_t fe_cands[XR_AUDIO_PLAYBACK_FE_SLOTS];
            size_t fe_cnt = xr_audio_build_playback_fe_candidates(
                s->stream_flags, __atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE), fe_cands);
            uint32_t rb_cands[XR_AUDIO_PLAYBACK_FE_SLOTS + 1u];
            size_t rb_cnt = 0u;
            rb_cands[rb_cnt++] = old_dev;
            for (size_t k = 0u; k < fe_cnt; k++) {
                if (fe_cands[k] != old_dev) rb_cands[rb_cnt++] = fe_cands[k];
            }
            for (size_t k = 0u; k < rb_cnt && !s->tinyalsa_pcm; k++) {
                uint32_t cand = rb_cands[k];
                if (xr_audio_playback_fe_in_use(ctx, cand, s, false)) continue;
                struct tinyalsa_pcm_config rb_cfg;
                memset(&rb_cfg, 0, sizeof(rb_cfg));
                rb_cfg.channels = s->channels;
                rb_cfg.rate = old_hw_sr ? old_hw_sr : 48000u;
                rb_cfg.period_size = (cand == 0u || ((s->stream_flags & DIJUN_AUDIO_FLAG_LOW_LATENCY) != 0u))
                                         ? (rb_cfg.rate / 200u)
                                         : (rb_cfg.rate / 50u);
                if (rb_cfg.period_size < 16u) rb_cfg.period_size = 16u;
                rb_cfg.period_count = 4u;
                rb_cfg.format = TINYALSA_PCM_FORMAT_S16;
                errno = 0;
                void *rb_pcm = ctx->fn_pcm_open(0u, cand, TINYALSA_PCM_OUT, &rb_cfg);
                int rb_err = errno;
                if (rb_pcm && ctx->fn_pcm_is_ready(rb_pcm)) {
                    s->tinyalsa_pcm = rb_pcm;
                    if (cand != old_dev) {
                        s->pcm_device_id = cand;
                        const char *uc = out_route_to_xml_path_for_dev(DIJUN_AUDIO_ROUTE_SPEAKER, cand, false);
                        if (uc) apply_fe_only_xml_route_out(ctx, cand, uc);
                    }
                    break;
                }
                if (rb_pcm && ctx->fn_pcm_close) ctx->fn_pcm_close(rb_pcm);
                if (rb_err != EBUSY) break;
            }
        }
        bridge_diag_logf("hot_migrate_to_usb fail sid=%u card=%d rate=%u rc=%d rollback_pcm=%d",
                         s->stream_id, plan.card_idx, plan.rate_hz, mig_open_rc,
                         (s->tinyalsa_pcm != NULL) ? 1 : 0);
        return false;
    }

    if (!closed_old_early) {
        xr_audio_render_bump_epoch_locked(s);
        void *old_pcm = xr_audio_detach_stream_pcm_locked(s);
        if (old_pcm && ctx->fn_pcm_close) ctx->fn_pcm_close(old_pcm);
        int old_fd = xr_audio_detach_stream_usb_fd_locked(s);
        if (old_fd >= 0) close(old_fd);
    }
    s->tinyalsa_pcm = new_pcm;
    s->usb_dac_fd = new_fd;
    s->usb_dac_card_idx = plan.card_idx;
    s->usb_dac_alsa_fmt = plan.alsa_fmt;
    s->bit_perfect_active = enable_bp;
    s->dop_dsd_rate = enable_bp ? plan.dop_dsd_rate : 0u;
    s->pcm_device_id = XR_AUDIO_PCM_DEV_USB_DAC_BASE + (uint32_t)plan.card_idx;
    s->hw_sample_rate = plan.rate_hz;
    s->dp_mi2s0_active = false;
    s->dp_be_rate_hz = 0u;
    s->dp_be_bits = 0u;
    s->dp_be_ch = 0u;
    s->dp_be_pcm_fmt = 0u;
    s->first_write_logged = false;
    s->usb_migrate_last_try_ms = 0ull;
    if (enable_bp) {
        s->stream_flags |= DIJUN_AUDIO_FLAG_USB_BIT_PERFECT;
        if (s->ring) {
            __atomic_fetch_or(&s->ring->stream_flags, DIJUN_AUDIO_FLAG_USB_BIT_PERFECT, __ATOMIC_RELEASE);
        }
    } else {
        s->stream_flags &= ~(DIJUN_AUDIO_FLAG_USB_BIT_PERFECT | DIJUN_AUDIO_FLAG_USB_DOP_DSD);
        if (s->ring) {
            __atomic_fetch_and(&s->ring->stream_flags,
                               ~(DIJUN_AUDIO_FLAG_USB_BIT_PERFECT | DIJUN_AUDIO_FLAG_USB_DOP_DSD),
                               __ATOMIC_RELEASE);
        }
    }
    if (s->ring) {
        __atomic_store_n(&s->ring->route_id, DIJUN_AUDIO_ROUTE_USB_HEADSET, __ATOMIC_RELEASE);
    }
    dijun_src48_reset(&s->src48, s->sample_rate, s->hw_sample_rate, s->channels);
    if (old_dev < XR_AUDIO_PLAYBACK_FE_SLOTS && !xr_audio_playback_fe_in_use(ctx, old_dev, s, false)) {
        reset_fe_xml_route_out(ctx, old_dev);
    }
    pthread_mutex_lock(&ctx->profile_lock);
    ctx->active_dac_plan = plan;
    pthread_mutex_unlock(&ctx->profile_lock);
    /* R3.5.7-C (3b insert): 30ms zero pre-roll for freshly powered USB DAC + SpatialDap/DSP reset +
     * >=30ms linear fade-in (both PATH B and PATH A transition window; steady-state PATH A stays
     * 100% bit-exact zero-touch once the 30ms fade completes). */
    xr_audio_arm_pop_guard_locked(ctx, s, XR_AUDIO_POP_GUARD_PREROLL_USB_MS,
                                  DIJUN_AUDIO_ROUTE_USB_HEADSET, true);
    if (usb_open_silence_frames > 0u) {
        s->pop_guard_preroll_frames =
            (s->pop_guard_preroll_frames > usb_open_silence_frames)
                ? (s->pop_guard_preroll_frames - usb_open_silence_frames)
                : 0u;
    }
    ctx->stat_usb_hot_migrations++;
    bridge_diag_logf("hot_migrate_to_usb ok sid=%u old_dev=%u -> card=%d rate=%u fmt=%u bp=%d preroll=%u fade=%u",
                     s->stream_id, old_dev, plan.card_idx, plan.rate_hz,
                     plan.alsa_fmt, (int)enable_bp, s->pop_guard_preroll_frames, s->pop_guard_fade_ms);
    return true;
}

static bool xr_audio_migrate_render_stream_to_card0(struct xr_audio_ctx *ctx,
                                                    struct xr_audio_stream *s,
                                                    uint32_t target_route,
                                                    bool spatial_dap_already_reset) {
    if (!ctx || !s || !s->in_use || s->is_capture) {
        return false;
    }
    bool was_dsd = xr_audio_stream_forbid_card0_fallback(s);
    bool was_usb = (s->usb_dac_card_idx >= 1 || s->bit_perfect_active || s->usb_dac_fd >= 0);
    bool was_detached_pcm = (!was_usb && !ctx->mock_mode && !s->tinyalsa_pcm && s->usb_dac_fd < 0 && !was_dsd);
    if (!was_usb && !was_detached_pcm) {
        return false;
    }
    int32_t old_card = s->usb_dac_card_idx;
    xr_audio_render_bump_epoch_locked(s);
    {
        void *old_pcm = xr_audio_detach_stream_pcm_locked(s);
        if (old_pcm && ctx->fn_pcm_close) ctx->fn_pcm_close(old_pcm);
    }
    {
        int old_fd = xr_audio_detach_stream_usb_fd_locked(s);
        if (old_fd >= 0) close(old_fd);
    }
    s->bit_perfect_active = false;
    s->usb_dac_card_idx = -1;
    s->usb_dac_alsa_fmt = DIJUN_ALSA_FMT_S16_LE;
    s->first_write_logged = false;
    /* R2 P1-1: Defer ring->route_id and ring->stream_flags mutation until card0 pcm_open
     * succeeds so Ring 3 VDI recovery still observes was_on_usb=true if Ring 2 fails (EBUSY).
     * Preserve DSD sticky flags & dop_dsd_rate across fail-closed unplug until close_stream. */
    if (!was_dsd) {
        s->dop_dsd_rate = 0u;
        s->stream_flags &= ~(DIJUN_AUDIO_FLAG_USB_BIT_PERFECT |
                             DIJUN_AUDIO_FLAG_USB_DOP_DSD |
                             DIJUN_AUDIO_FLAG_USB_NATIVE_DSD);
    } else {
        s->stream_flags &= ~DIJUN_AUDIO_FLAG_USB_BIT_PERFECT;
        if (s->ring) {
            __atomic_fetch_and(&s->ring->stream_flags,
                               ~DIJUN_AUDIO_FLAG_USB_BIT_PERFECT,
                               __ATOMIC_RELEASE);
        }
    }
    xr_clear_active_dac_plan_if_idle(ctx, s);

    /* Never feed raw Native DSD or DoP DSD bitstreams into speaker PCM: fail-closed so VDI reopens PCM. */
    if (was_dsd || s->channels < 1u || s->channels > 2u) {
        bridge_diag_logf("hot_unplug_dsd_usb closed sid=%u old_card=%d (fail-closed, awaiting reopen)",
                         s->stream_id, old_card);
        return false;
    }

    uint32_t fe_cands[XR_AUDIO_PLAYBACK_FE_SLOTS];
    size_t fe_cnt = xr_audio_build_playback_fe_candidates(s->stream_flags, target_route, fe_cands);

    uint32_t base_hw_sr = (s->sample_rate > 48000u) ? 48000u : s->sample_rate;
    uint32_t dp_be_rate = 48000u, dp_be_bits = 16u, dp_be_ch = s->channels, dp_be_fmt = TINYALSA_PCM_FORMAT_S16;
    bool to_dp = (target_route == DIJUN_AUDIO_ROUTE_DP_AUX);
    if (to_dp) {
        /* R2-P1-2: Negotiate & program FK_XR_MI2S0_RX BE geometry before opening card0 PCM */
        refresh_dp_audio_policy_if_changed(ctx, true);
        xr_audio_plan_dp_mi2s0_be(ctx, s->sample_rate, 16u, s->channels,
                                  &dp_be_rate, &dp_be_bits, &dp_be_ch, &dp_be_fmt);
        dp_be_bits = 16u;
        dp_be_fmt = TINYALSA_PCM_FORMAT_S16;
        if (dp_be_ch > s->channels || dp_be_ch < 1u) dp_be_ch = s->channels;
        base_hw_sr = dp_be_rate;
    }

    uint32_t picked_dev = 1u;
    uint32_t new_hw_sr = base_hw_sr;
    void *new_pcm = NULL;
    bool found_fe = false;
    bool tried_open = false;
    for (size_t k = 0; k < fe_cnt; k++) {
        uint32_t cand_dev = fe_cands[k];
        if (xr_audio_playback_fe_in_use(ctx, cand_dev, s, false)) continue;
        const char *uc = out_route_to_xml_path_for_dev(target_route, cand_dev, false);
        if (!uc) uc = out_route_to_xml_path_for_dev(target_route, 1u, false);
        bool had_fe_active = (cand_dev < XR_AUDIO_PLAYBACK_FE_SLOTS &&
                              ctx->active_fe_path_out[cand_dev][0] != '\0');
        if (!xr_audio_is_aidl_incall_owned(ctx)) {
            apply_xml_route_out_for_fe(ctx, cand_dev, uc, out_route_to_dev_path(target_route));
        } else {
            apply_fe_only_xml_route_out(ctx, cand_dev, uc);
        }
        if (to_dp) {
            (void)xr_audio_write_dp_mi2s0_kctl(ctx, dp_be_rate, dp_be_bits, dp_be_ch, dp_be_fmt);
        }
        if (ctx->mock_mode) {
            picked_dev = cand_dev;
            found_fe = true;
            break;
        }
        if (!ctx->fn_pcm_open || !ctx->fn_pcm_is_ready) {
            if (!had_fe_active) reset_fe_xml_route_out(ctx, cand_dev);
            return false;
        }
        tried_open = true;
        uint32_t cand_sr = base_hw_sr;
        struct tinyalsa_pcm_config pcfg;
        memset(&pcfg, 0, sizeof(pcfg));
        pcfg.channels = s->channels;
        pcfg.rate = cand_sr;
        pcfg.period_size = (cand_dev == 0u || ((s->stream_flags & DIJUN_AUDIO_FLAG_LOW_LATENCY) != 0u))
                               ? (cand_sr / 200u)
                               : (cand_sr / 50u);
        if (pcfg.period_size < 16u) pcfg.period_size = 16u;
        pcfg.period_count = 4u;
        pcfg.format = TINYALSA_PCM_FORMAT_S16;
        errno = 0;
        new_pcm = ctx->fn_pcm_open(0, cand_dev, TINYALSA_PCM_OUT, &pcfg);
        int open_err = errno;
        if ((!new_pcm || !ctx->fn_pcm_is_ready(new_pcm)) && open_err != EBUSY &&
            !to_dp && cand_sr != 48000u) {
            if (new_pcm && ctx->fn_pcm_close) ctx->fn_pcm_close(new_pcm);
            cand_sr = 48000u;
            pcfg.rate = cand_sr;
            pcfg.period_size = (cand_dev == 0u || ((s->stream_flags & DIJUN_AUDIO_FLAG_LOW_LATENCY) != 0u))
                                   ? (cand_sr / 200u)
                                   : (cand_sr / 50u);
            errno = 0;
            new_pcm = ctx->fn_pcm_open(0, cand_dev, TINYALSA_PCM_OUT, &pcfg);
            open_err = errno;
        }
        if (new_pcm && ctx->fn_pcm_is_ready(new_pcm)) {
            picked_dev = cand_dev;
            new_hw_sr = cand_sr;
            found_fe = true;
            break;
        }
        if (new_pcm && ctx->fn_pcm_close) ctx->fn_pcm_close(new_pcm);
        new_pcm = NULL;
        if (!had_fe_active) reset_fe_xml_route_out(ctx, cand_dev);
        bridge_diag_logf("hot_migrate_to_card0 pcm_open fail sid=%u dev=%u rate=%u errno=%d",
                         s->stream_id, cand_dev, cand_sr, open_err);
        if (open_err != EBUSY) break;
    }
    if (!found_fe) {
        if (!tried_open) {
            bridge_diag_logf("hot_migrate_to_card0 no free FE sid=%u old_card=%d", s->stream_id, old_card);
        }
        return false;
    }
    s->tinyalsa_pcm = new_pcm;
    s->pcm_device_id = picked_dev;
    s->hw_sample_rate = new_hw_sr;
    s->dp_mi2s0_active = to_dp;
    s->dp_be_rate_hz = to_dp ? dp_be_rate : 0u;
    s->dp_be_bits = to_dp ? dp_be_bits : 0u;
    s->dp_be_ch = to_dp ? dp_be_ch : 0u;
    s->dp_be_pcm_fmt = to_dp ? dp_be_fmt : 0u;
    if (s->ring) {
        __atomic_fetch_and(&s->ring->stream_flags,
                           ~(DIJUN_AUDIO_FLAG_USB_BIT_PERFECT |
                             DIJUN_AUDIO_FLAG_USB_DOP_DSD |
                             DIJUN_AUDIO_FLAG_USB_NATIVE_DSD),
                           __ATOMIC_RELEASE);
        __atomic_store_n(&s->ring->route_id, target_route, __ATOMIC_RELEASE);
    }
    dijun_src48_reset(&s->src48, s->sample_rate, s->hw_sample_rate, s->channels);
    /* R3.5.7-C (3b unplug): SpatialDap IIR + speaker DSP reset, 40ms zero pre-roll on speaker/earpiece
     * (30ms on DP) and >=30ms fade-in before the first audible sample. */
    xr_audio_arm_pop_guard_locked(ctx, s, xr_audio_pop_guard_preroll_ms_for_route(target_route),
                                  target_route, !spatial_dap_already_reset);
    ctx->stat_usb_hot_migrations++;
    bridge_diag_logf("hot_migrate_to_card0 ok sid=%u old_card=%d -> dev=%u route=%u rate=%u bits=%u dp=%d preroll=%u fade=%u",
                     s->stream_id, old_card, picked_dev, target_route, new_hw_sr, s->bit_width, (int)to_dp,
                     s->pop_guard_preroll_frames, s->pop_guard_fade_ms);
    return true;
}

/* Ring 2 (R3.5.6-C): Inline zero-drop USB unplug fallback inside commit_render().
 * On -ENODEV/-EBADFD/-EINVAL/-EIO/-EPIPE/-ENXIO/-ESHUTDOWN from a USB DAC handle,
 * immediately close dead USB handle, clear bit_perfect_active, resolve live fallback
 * route (SPEAKER or in-call EARPIECE/SPEAKER), migrate to card0 PATH B, and allow
 * the caller to re-render the EXACT SAME chunk without returning an error to audio_host. */
static bool xr_audio_inline_fallback_usb_to_card0_locked(struct xr_audio_ctx *ctx,
                                                         struct xr_audio_stream *s,
                                                         int err) {
    if (!ctx || !s) return false;
    int32_t dead_card = s->usb_dac_card_idx;
    uint32_t prev_route = __atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE);
    uint32_t fb_route = xr_audio_pick_unplug_fallback_route_locked(ctx);
    uint32_t cm = __atomic_load_n(&ctx->call_mode, __ATOMIC_ACQUIRE);
    bool in_call = (cm == DIJUN_AUDIO_MODE_IN_CALL);

    /* Confirm whether USB card is gone in sysroot/procfs or error is definitive disconnect. */
    bool mark_gone = (err == -ENODEV || err == -ENXIO || err == -ESHUTDOWN || err == -EBADFD);
    if (!mark_gone) {
        const char *dac_root = getenv("DIJUN_USB_DAC_SYSROOT");
        struct xr_usb_dac_caps probe_c;
        memset(&probe_c, 0, sizeof(probe_c));
        probe_c.card_idx = -1;
        if (xr_usb_dac_probe_caps(dac_root, &probe_c) != 0 || !probe_c.connected) {
            mark_gone = true;
        }
    }
    if (mark_gone) {
        pthread_mutex_lock(&ctx->profile_lock);
        ctx->usb_dac_caps.connected = false;
        ctx->usb_dac_caps.card_idx = -1;
        ctx->usb_dac_caps.card_name[0] = '\0';
        pthread_mutex_unlock(&ctx->profile_lock);
        ctx->usb_mixer_logged_card = -1;
        /* R2 P0-3: Also demote stuck USB_MIC(104) back to BUILTIN_MIC / BACK_MIC on unplug
         * so built-in mic capture never stays stranded on "usb headset mic". */
        if (__atomic_load_n(&ctx->active_in_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_USB_MIC) {
            uint32_t fb_in = (in_call && fb_route == DIJUN_AUDIO_ROUTE_SPEAKER)
                                 ? DIJUN_AUDIO_ROUTE_BACK_MIC
                                 : DIJUN_AUDIO_ROUTE_BUILTIN_MIC;
            __atomic_store_n(&ctx->active_in_route, fb_in, __ATOMIC_RELEASE);
            if (!xr_audio_is_aidl_incall_owned(ctx)) {
                if (in_call) {
                    apply_voice_xml_route_in(ctx, in_route_to_xml_path(fb_in, true),
                                             in_route_to_dev_path(fb_in));
                } else if (has_stream_dir(ctx, true, false)) {
                    uint32_t cap_dev = xr_audio_active_cap_dev(ctx);
                    apply_xml_route_in_for_dev(ctx, cap_dev,
                                               in_route_to_xml_path_for_dev(fb_in, cap_dev, false),
                                               in_route_to_dev_path(fb_in));
                } else {
                    if (ctx->ar_handle && ctx->fn_ar_reset_and_update) {
                        if (ctx->active_path_in[0] != '\0') {
                            (void)ctx->fn_ar_reset_and_update(ctx->ar_handle, ctx->active_path_in);
                        }
                        if (ctx->active_dev_in[0] != '\0') {
                            (void)ctx->fn_ar_reset_and_update(ctx->ar_handle, ctx->active_dev_in);
                        }
                    }
                    ctx->active_path_in[0] = '\0';
                    ctx->active_dev_in[0] = '\0';
                }
            }
            for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
                if (ctx->streams[i].in_use && ctx->streams[i].is_capture && ctx->streams[i].ring) {
                    __atomic_store_n(&ctx->streams[i].ring->route_id, fb_in, __ATOMIC_RELEASE);
                }
            }
        }
    }

    __atomic_store_n(&ctx->active_out_route, fb_route, __ATOMIC_RELEASE);
    if (fb_route == DIJUN_AUDIO_ROUTE_SPEAKER && prev_route != DIJUN_AUDIO_ROUTE_SPEAKER) {
        xr_audio_reset_dsp_reprobe_state(ctx, true);
    }

    /* R3.5.7-C (3b unplug pop-free ordering):
     *   (1) close dead USB handles of this stream and peers pinned to the same dead card;
     *   (2) zero SpatialDap IIR/xtalk state;
     *   (3) apply target SPEAKER (or in-call voice) XML route BEFORE opening card0 PCM;
     *   (4) open card0 PCM (arms 40ms zero pre-roll + >=30ms fade-in);
     *   (5) immediately emit the 40ms digital-zero pre-roll on card0; caller DROPS the
     *       interrupted USB chunk (never replays full-scale interrupted audio). */
    bool peer_dead[XR_MAX_AUDIO_STREAMS];
    bool any_card0_capable = (!xr_audio_stream_forbid_card0_fallback(s) && s->channels >= 1u && s->channels <= 2u);
    for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
        struct xr_audio_stream *ps = &ctx->streams[i];
        peer_dead[i] = (ps != s && ps->in_use && !ps->is_capture &&
                        xr_stream_uses_usb_out(ps) && (dead_card < 1 || ps->usb_dac_card_idx == dead_card));
        if (peer_dead[i] && !xr_audio_stream_forbid_card0_fallback(ps) && ps->channels >= 1u && ps->channels <= 2u) {
            any_card0_capable = true;
        }
    }
    xr_audio_close_usb_out_handles_locked(ctx, s);
    for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
        if (peer_dead[i]) xr_audio_close_usb_out_handles_locked(ctx, &ctx->streams[i]);
    }
    xr_audio_pop_guard_reset_spatial_dap_locked(ctx, 48000u);
    if (in_call) {
        if (xr_audio_is_aidl_incall_owned(ctx)) {
            if (!xr_bndk_enqueue_locked(ctx, XR_BNDK_DIRTY_ROUTE, DIJUN_AUDIO_MODE_IN_CALL,
                                        fb_route, ctx->voice_vol_q20,
                                        __atomic_load_n(&ctx->mic_muted, __ATOMIC_ACQUIRE))) {
                xr_activate_alsa_incall_fallback(ctx);
            }
        } else {
            apply_voice_xml_route_out(ctx, out_route_to_xml_path(fb_route, false, true),
                                      out_route_to_voice_dev_path(fb_route));
        }
    } else if (any_card0_capable) {
        if (fb_route == DIJUN_AUDIO_ROUTE_SPEAKER &&
            (prev_route != DIJUN_AUDIO_ROUTE_SPEAKER || !xr_has_active_speaker_pcm_stream_locked(ctx)) &&
            xr_audio_has_card0_mixer(ctx)) {
            ctx->spk_amp_soft_pending = true;
            ctx->spk_amp_soft_armed_ms = br_mono_ms();
        }
        /* R2 P1-7: Switch card0 BE device path (CS35L43 amp / earpiece) BEFORE pcm_open without
         * speculatively opening active_fe_path_out[1]; each migrated stream opens its own FE. */
        apply_xml_route_out_all_active_ex(ctx, fb_route, false);
    }
    bool ok = xr_audio_migrate_render_stream_to_card0(ctx, s, fb_route, true);
    /* Proactively migrate any peer streams still pinned to the same dead USB card. */
    bool any_peer_ok = false;
    for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
        if (peer_dead[i]) {
            struct xr_audio_stream *ps = &ctx->streams[i];
            if (xr_audio_migrate_render_stream_to_card0(ctx, ps, fb_route, true)) {
                any_peer_ok = true;
                if (__atomic_load_n(&ps->running, __ATOMIC_ACQUIRE) && !ps->paused &&
                    ps->pop_guard_preroll_frames > 0u) {
                    (void)xr_audio_emit_pop_guard_preroll_locked(ctx, ps);
                }
            }
        }
    }
    if (ok) {
        if (__atomic_load_n(&s->running, __ATOMIC_ACQUIRE) && !s->paused &&
            s->pop_guard_preroll_frames > 0u) {
            (void)xr_audio_emit_pop_guard_preroll_locked(ctx, s);
        }
    }
    if (ok || any_peer_ok) {
        __atomic_add_fetch(&ctx->stat_usb_inline_fallbacks, 1ull, __ATOMIC_RELAXED);
    }
    /* R8-r6 P1-10: Always flush/ramp pending muted CS35L43 when no eligible active speaker PCM exists
     * (including when inline fallback failed after enabling CS35L43 at 0/0). */
    xr_audio_maybe_flush_spk_amp_soft_locked(ctx);
    xr_audio_write_runtime_state(ctx);
    if (ok) {
        bridge_diag_logf("usb_inline_fallback ok sid=%u err=%d dead_card=%d -> route=%u dev=%u preroll=%llu",
                         s->stream_id, err, dead_card, fb_route, s->pcm_device_id,
                         (unsigned long long)s->pop_guard_preroll_emitted);
    } else {
        bridge_diag_logf("usb_inline_fallback fail sid=%u err=%d dead_card=%d -> route=%u peer_ok=%d (escalate to VDI)",
                         s->stream_id, err, dead_card, fb_route, (int)any_peer_ok);
    }
    return ok;
}

static void xr_audio_scale_volume_pcm_wire(uint8_t *raw,
                                           uint32_t frames,
                                           uint32_t channels,
                                           uint32_t bytes_per_frame,
                                           uint32_t sample_fmt,
                                           uint32_t volume_q20,
                                           uint32_t *out_peak_s16) {
    if (!raw || frames == 0u || channels == 0u || bytes_per_frame == 0u) return;
    uint32_t bps = bytes_per_frame / channels;
    if (bps != 3u && bps != 4u) return;
    bool scale_vol = (volume_q20 < 1000000u);
    double gain = (double)volume_q20 / 1000000.0;
    uint32_t peak16 = 0u;

    for (uint32_t f = 0u; f < frames; f++) {
        uint8_t *fr = raw + (size_t)f * bytes_per_frame;
        for (uint32_t c = 0u; c < channels; c++) {
            uint8_t *p = fr + (size_t)c * bps;
            if (bps == 3u && sample_fmt == DIJUN_ALSA_FMT_S24_3LE) {
                uint32_t u = (uint32_t)p[0] | ((uint32_t)p[1] << 8u) | ((uint32_t)p[2] << 16u);
                if (u & 0x800000u) u |= 0xFF000000u;
                int32_t s24 = 0;
                memcpy(&s24, &u, sizeof(s24));
                if (scale_vol) {
                    double sd = (double)s24 * gain;
                    if (sd > 8388607.0) sd = 8388607.0;
                    if (sd < -8388608.0) sd = -8388608.0;
                    s24 = (int32_t)(sd >= 0.0 ? (sd + 0.5) : (sd - 0.5));
                    uint32_t out_u = 0u;
                    memcpy(&out_u, &s24, sizeof(out_u));
                    p[0] = (uint8_t)(out_u & 0xFFu);
                    p[1] = (uint8_t)((out_u >> 8u) & 0xFFu);
                    p[2] = (uint8_t)((out_u >> 16u) & 0xFFu);
                }
                int32_t a16 = (s24 < 0 ? -s24 : s24) >> 8;
                if ((uint32_t)a16 > peak16) peak16 = (uint32_t)a16;
            } else if (bps == 4u && sample_fmt == DIJUN_ALSA_FMT_S24_LE) {
                uint32_t u = (uint32_t)p[0] | ((uint32_t)p[1] << 8u) |
                             ((uint32_t)p[2] << 16u) | ((uint32_t)p[3] << 24u);
                u &= 0x00FFFFFFu;
                if (u & 0x800000u) u |= 0xFF000000u;
                int32_t s24 = 0;
                memcpy(&s24, &u, sizeof(s24));
                if (scale_vol) {
                    double sd = (double)s24 * gain;
                    if (sd > 8388607.0) sd = 8388607.0;
                    if (sd < -8388608.0) sd = -8388608.0;
                    s24 = (int32_t)(sd >= 0.0 ? (sd + 0.5) : (sd - 0.5));
                    uint32_t out_u = 0u;
                    memcpy(&out_u, &s24, sizeof(out_u));
                    p[0] = (uint8_t)(out_u & 0xFFu);
                    p[1] = (uint8_t)((out_u >> 8u) & 0xFFu);
                    p[2] = (uint8_t)((out_u >> 16u) & 0xFFu);
                    p[3] = (uint8_t)((out_u >> 24u) & 0xFFu);
                }
                int32_t a16 = (s24 < 0 ? -s24 : s24) >> 8;
                if ((uint32_t)a16 > peak16) peak16 = (uint32_t)a16;
            } else if (bps == 4u) {
                uint32_t u = (uint32_t)p[0] | ((uint32_t)p[1] << 8u) |
                             ((uint32_t)p[2] << 16u) | ((uint32_t)p[3] << 24u);
                int32_t s32 = 0;
                memcpy(&s32, &u, sizeof(s32));
                if (scale_vol) {
                    double sd = (double)s32 * gain;
                    if (sd > 2147483647.0) sd = 2147483647.0;
                    if (sd < -2147483648.0) sd = -2147483648.0;
                    int64_t s64 = (int64_t)(sd >= 0.0 ? (sd + 0.5) : (sd - 0.5));
                    if (s64 > INT32_MAX) s64 = INT32_MAX;
                    if (s64 < INT32_MIN) s64 = INT32_MIN;
                    s32 = (int32_t)s64;
                    uint32_t out_u = 0u;
                    memcpy(&out_u, &s32, sizeof(out_u));
                    p[0] = (uint8_t)(out_u & 0xFFu);
                    p[1] = (uint8_t)((out_u >> 8u) & 0xFFu);
                    p[2] = (uint8_t)((out_u >> 16u) & 0xFFu);
                    p[3] = (uint8_t)((out_u >> 24u) & 0xFFu);
                }
                int64_t a32 = (s32 < 0) ? -(int64_t)s32 : (int64_t)s32;
                uint32_t a16 = (uint32_t)(a32 >> 16);
                if (a16 > peak16) peak16 = a16;
            }
        }
    }
    if (out_peak_s16) *out_peak_s16 = (peak16 > 32767u) ? 32767u : peak16;
}

static int xr_audio_commit_render_locked(struct xr_audio_ctx *ctx, struct xr_audio_stream *s,
                                         uint32_t max_frames, struct dijun_audio_xfer_resp *resp) {
    if (!ctx || !s || !s->in_use || s->is_capture || !s->ring || !resp) return -EINVAL;
    if (!__atomic_load_n(&s->running, __ATOMIC_ACQUIRE) || s->paused) return -EPIPE;
    uint32_t my_epoch = s->render_epoch;
    if (!ctx->mock_mode && !s->tinyalsa_pcm && s->usb_dac_fd < 0) {
        if (xr_audio_stream_forbid_card0_fallback(s) || !xr_audio_inline_fallback_usb_to_card0_locked(ctx, s, -ENODEV)) {
            xr_audio_maybe_flush_spk_amp_soft_locked(ctx);
            return -ENODEV;
        }
        my_epoch = s->render_epoch;
    }

    /* Opportunistic deferred USB attach: if SET_ROUTE(USB) arrived slightly before
     * /dev/snd/pcmC1D0p was created by ueventd, hot-switch within <=10ms on active render. */
    uint32_t cur_out_route = __atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE);
    if (cur_out_route == DIJUN_AUDIO_ROUTE_USB_HEADSET &&
        !s->dp_bit_exact_active && s->usb_dac_card_idx < 1 && !xr_audio_is_dsd_stream(s)) {
        uint64_t now_ms = br_mono_ms();
        if (s->usb_migrate_last_try_ms == 0ull || now_ms < s->usb_migrate_last_try_ms ||
            (now_ms - s->usb_migrate_last_try_ms) >= XR_AUDIO_USB_DEFERRED_ATTACH_THROTTLE_MS) {
            s->usb_migrate_last_try_ms = now_ms;
            const char *dac_root = getenv("DIJUN_USB_DAC_SYSROOT");
            struct xr_usb_dac_caps live_caps;
            memset(&live_caps, 0, sizeof(live_caps));
            live_caps.card_idx = -1;
            if (xr_usb_dac_probe_caps(dac_root, &live_caps) == 0 &&
                live_caps.connected && live_caps.card_idx >= 1) {
                pthread_mutex_lock(&ctx->profile_lock);
                ctx->usb_dac_caps = live_caps;
                pthread_mutex_unlock(&ctx->profile_lock);
                if (xr_audio_migrate_render_stream_to_usb(ctx, s, &live_caps)) {
                    my_epoch = s->render_epoch;
                    xr_audio_write_runtime_state(ctx);
                }
            }
        }
    }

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

    /* 8192B raw_stage holds up to 1024 input frames; unpack_s16 & src_stage handle 24/32b->S16 & SRC */
    _Alignas(8) uint8_t raw_stage[1024u * 8u];
    int16_t unpack_s16[1024u * 2u];
    int16_t src_stage[2048u * 2u];
    int32_t usb_s32_stage[2048u * 2u];
    int16_t *stage_buf = (int16_t *)raw_stage;

    /* Snapshot profile flags cleanly */
    xr_audio_reload_profile_conf_ex(ctx, false, false);
    pthread_mutex_lock(&ctx->profile_lock);
    struct dijun_audio_profile_cfg prof = ctx->profile;
    pthread_mutex_unlock(&ctx->profile_lock);

    uint32_t cm = __atomic_load_n(&ctx->call_mode, __ATOMIC_ACQUIRE);
    uint32_t done = 0;
    bool chunk_usb_fallback_retried = false;
    cur_out_route = __atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE);
    bool enforce_12db = (!s->bit_perfect_active) &&
                        (!xr_stream_uses_usb_out(s)) &&
                        (cur_out_route == DIJUN_AUDIO_ROUTE_SPEAKER) &&
                        !(ctx->dsp_hw_verified && ctx->smartpa_protected);
    if (cur_out_route == DIJUN_AUDIO_ROUTE_DP_AUX) {
        refresh_dp_audio_policy_if_changed(ctx, false);
    }

    if (s->render_needs_prepare) {
        s->render_needs_prepare = false;
        if (s->tinyalsa_pcm && ctx->fn_pcm_prepare) {
            bool prep_ret = false;
            (void)xr_audio_render_pcm_prepare_locked(ctx, s, &prep_ret);
            if (prep_ret || !s->in_use || !__atomic_load_n(&s->running, __ATOMIC_ACQUIRE) ||
                s->paused || s->render_epoch != my_epoch) {
                return (!s->in_use || !__atomic_load_n(&s->running, __ATOMIC_ACQUIRE) || s->paused) ? -EPIPE : 0;
            }
        }
        if (s->usb_dac_fd >= 0) {
            (void)xr_audio_usb_ioctl(ctx, s->usb_dac_fd, XR_SNDRV_PCM_IOCTL_DROP, NULL);
            (void)xr_audio_usb_ioctl(ctx, s->usb_dac_fd, XR_SNDRV_PCM_IOCTL_PREPARE, NULL);
        }
    }

    uint32_t preroll_emitted = 0u;
    if (to_consume > 0u && s->pop_guard_preroll_frames > 0u) {
        preroll_emitted = xr_audio_emit_pop_guard_preroll_ex(ctx, s, true);
        if (!s->in_use || !__atomic_load_n(&s->running, __ATOMIC_ACQUIRE) ||
            s->paused || s->render_epoch != my_epoch) {
            goto finish_fenced;
        }
    }
    if (to_consume > 0u && ctx->spk_amp_soft_pending &&
        !xr_stream_uses_usb_out(s) && xr_audio_has_card0_mixer(ctx) &&
        __atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_SPEAKER) {
        if (preroll_emitted == 0u && s->tinyalsa_pcm && ctx->fn_pcm_writei) {
            uint32_t pframes = (s->hw_sample_rate ? s->hw_sample_rate : s->sample_rate) / 50u;
            if (pframes < 64u) pframes = 64u;
            if (pframes > 960u) pframes = 960u;
            uint32_t z_bpf = s->bytes_per_frame;
            if (z_bpf == 0u || z_bpf > sizeof(k_xr_pop_guard_zero)) z_bpf = 0u;
            uint32_t max_z = (z_bpf > 0u) ? (uint32_t)(sizeof(k_xr_pop_guard_zero) / z_bpf) : 0u;
            uint32_t z_left = pframes;
            while (z_left > 0u && max_z > 0u) {
                uint32_t zn = (z_left < max_z) ? z_left : max_z;
                bool z_ret = false;
                int z_err = 0;
                int zwrc = xr_audio_render_pcm_writei_locked(ctx, s, k_xr_pop_guard_zero, zn, &z_err, &z_ret);
                if (z_ret || !s->in_use || !__atomic_load_n(&s->running, __ATOMIC_ACQUIRE) ||
                    s->paused || s->render_epoch != my_epoch) {
                    goto finish_fenced;
                }
                if (zwrc < 0) break;
                z_left -= zn;
            }
        }
        if (ctx->spk_amp_soft_pending && !xr_stream_uses_usb_out(s) &&
            __atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_SPEAKER) {
            xr_audio_ramp_speaker_amp_locked(ctx);
        }
    }

    while (done < to_consume) {
        if (done > 0u) {
            if (!s->in_use || !__atomic_load_n(&s->running, __ATOMIC_ACQUIRE) ||
                s->paused || s->render_epoch != my_epoch) {
                goto finish_fenced;
            }
            if (__atomic_load_n(&ctx->route_switch_waiters, __ATOMIC_ACQUIRE) > 0u) {
                break;
            }
        }
        cur_out_route = __atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE);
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
        uint32_t usb_wire_bpf = bpf;
        bool bp_write_done = false;
        if (s->bit_perfect_active) {
            /* PATH A: External USB DAC Bit-Perfect hardware passthrough.
             * ZERO resampling, ZERO software volume attenuation, ZERO SpatialDap, ZERO speaker DSP. */
            size_t n_bytes = (size_t)chunk * bpf;
            if (prof.usb_dac_dop_dsd != 0u && s->bit_width >= 24u) {
                uint32_t dop = xr_usb_dac_detect_dop_marker_fmt(raw_stage, n_bytes,
                                                                s->sample_rate, s->bit_width,
                                                                s->channels, s->ring_sample_fmt);
                if (dop != 0u && s->dop_dsd_rate != dop) {
                    s->dop_dsd_rate = dop;
                    s->stream_flags |= DIJUN_AUDIO_FLAG_USB_DOP_DSD;
                    __atomic_fetch_or(&ring->stream_flags, DIJUN_AUDIO_FLAG_USB_DOP_DSD, __ATOMIC_RELEASE);
                    pthread_mutex_lock(&ctx->profile_lock);
                    ctx->active_dac_plan.dop_dsd_rate = dop;
                    pthread_mutex_unlock(&ctx->profile_lock);
                }
            }
            /* R2 P0-2: Apply format-aware >=30ms linear fade-in ONLY during armed route-switch
             * transition window on non-DSD PCM (zero-touch bit-exact passthrough in steady state). */
            if (!xr_audio_is_dsd_stream(s) &&
                (s->spk_dsp.mute_ramp.rem_frames > 0u || s->spk_dsp.mute_ramp.gain < 0.9999f)) {
                xr_audio_apply_mute_ramp_pcm_wire(&s->spk_dsp.mute_ramp, raw_stage, chunk,
                                                  s->channels, bpf, s->ring_sample_fmt);
            }
            const uint8_t *bp_wire_ptr = raw_stage;
            if (s->ring_sample_fmt == DIJUN_ALSA_FMT_S32_LE &&
                s->usb_dac_alsa_fmt == DIJUN_ALSA_FMT_S24_LE) {
                /* Wave A2-FIX (P0-1): Pack left-aligned VDI S32_LE -> ALSA right-aligned
                 * sign-extended S24_LE (>>8) so upper 8 MSB bits are never truncated. */
                xr_usb_dac_pack_s32_to_s24_le(raw_stage, (uint8_t *)usb_s32_stage,
                                              (size_t)chunk * s->channels);
                bp_wire_ptr = (const uint8_t *)usb_s32_stage;
            }
#if defined(DIJUN_DEV_TAP) && (DIJUN_DEV_TAP != 0)
            if (uniodeck_audio_tap_has_client()) {
                (void)uniodeck_audio_tap_submit_raw(s->sample_rate, s->channels, s->bit_width,
                                                    bpf, 0ULL, raw_stage, chunk);
            }
#endif
            blk_peak = 1u;

            if (s->usb_dac_fd >= 0) {
                uint32_t wrote_now = 0u;
                bool io_retired = false;
                int irc = xr_audio_render_usb_write_locked(ctx, s, bp_wire_ptr, chunk, bpf,
                                                           &wrote_now, &io_retired);
                if (io_retired || !s->in_use || !__atomic_load_n(&s->running, __ATOMIC_ACQUIRE) ||
                    s->paused || s->render_epoch != my_epoch) {
                    if (irc == 0) {
                        done += chunk;
                    } else if (wrote_now > 0u && wrote_now <= chunk) {
                        done += wrote_now;
                    }
                    goto finish_fenced;
                }
                if (irc < 0) {
                    if (!chunk_usb_fallback_retried && xr_is_usb_unplug_error(irc) &&
                        xr_audio_inline_fallback_usb_to_card0_locked(ctx, s, irc)) {
                        /* R3.5.7-C (3b): Pre-roll is already emitted on card0; DROP the interrupted
                         * USB chunk rather than replaying full-scale interrupted audio on speaker. */
                        my_epoch = s->render_epoch;
                        s->pop_guard_dropped_frames += chunk;
                        ctx->stat_pop_guard_dropped_frames += chunk;
                        done += chunk;
                        chunk_usb_fallback_retried = true;
                        cur_out_route = __atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE);
                        enforce_12db = (!s->bit_perfect_active) &&
                                       (!xr_stream_uses_usb_out(s)) &&
                                       (cur_out_route == DIJUN_AUDIO_ROUTE_SPEAKER) &&
                                       !(ctx->dsp_hw_verified && ctx->smartpa_protected);
                        if (cur_out_route == DIJUN_AUDIO_ROUTE_DP_AUX) {
                            refresh_dp_audio_policy_if_changed(ctx, false);
                        }
                        continue;
                    }
                    if (xr_is_usb_unplug_error(irc) && xr_stream_uses_usb_out(s)) {
                        xr_audio_detach_dead_usb_stream(ctx, s, true);
                    } else if (wrote_now > 0u && wrote_now <= chunk) {
                        /* Commit exact partial frames already written to ALSA to prevent duplicate replay */
                        size_t partial_bytes = (size_t)wrote_now * bpf;
                        s->bit_perfect_crc32 = xr_crc32_update(s->bit_perfect_crc32, bp_wire_ptr, partial_bytes);
                        s->bit_perfect_bytes_tx += partial_bytes;
                        ctx->stat_bit_perfect_frames += wrote_now;
                        done += wrote_now;
                    }
                    uint64_t cur_rd = xr_ring_advance_read_monotonic(ring, rd + done);
                    uint64_t cur_wr = __atomic_load_n(&ring->write_frames, __ATOMIC_ACQUIRE);
                    s->total_frames += done;
                    ctx->stat_rendered_frames += done;
                    resp->processed_frames = done;
                    resp->avail_frames = (cur_wr > cur_rd) ? (uint32_t)(cur_wr - cur_rd) : 0u;
                    resp->total_frames = s->total_frames;
                    return irc;
                }
                bp_write_done = true;
                s->bit_perfect_crc32 = xr_crc32_update(s->bit_perfect_crc32, bp_wire_ptr, n_bytes);
                s->bit_perfect_bytes_tx += n_bytes;
                ctx->stat_bit_perfect_frames += chunk;
            } else if (!s->tinyalsa_pcm) {
                /* Mock mode or fd-less bit-perfect accounting */
                s->bit_perfect_crc32 = xr_crc32_update(s->bit_perfect_crc32, bp_wire_ptr, n_bytes);
                s->bit_perfect_bytes_tx += n_bytes;
                ctx->stat_bit_perfect_frames += chunk;
            }
        } else if (s->dp_bit_exact_active) {
            /* PATH A2 (MOD11-W5): DP-1 MI2S0 bit-exact s16/s24/s32 & up to 8ch LPCM passthrough.
             * ZERO resampling, ZERO SpatialDap, ZERO speaker HPF/limiter, strict raw_stage bounds. */
            size_t n_bytes = (size_t)chunk * bpf;
            if (__atomic_load_n(&s->muted, __ATOMIC_ACQUIRE) || s->volume_q20 == 0u) {
                memset(raw_stage, 0, n_bytes);
                blk_peak = 0u;
            } else {
                if (!xr_audio_is_dsd_stream(s) &&
                    (s->spk_dsp.mute_ramp.rem_frames > 0u || s->spk_dsp.mute_ramp.gain < 0.9999f)) {
                    xr_audio_apply_mute_ramp_pcm_wire(&s->spk_dsp.mute_ramp, raw_stage, chunk,
                                                      s->channels, bpf, s->ring_sample_fmt);
                }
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
        } else if (xr_stream_uses_usb_out(s) && s->sample_rate == hw_sr &&
                   ((s->ring_sample_fmt == s->usb_dac_alsa_fmt &&
                     (s->usb_dac_alsa_fmt == DIJUN_ALSA_FMT_S24_3LE ||
                      s->usb_dac_alsa_fmt == DIJUN_ALSA_FMT_S32_LE)) ||
                    (s->ring_sample_fmt == DIJUN_ALSA_FMT_S32_LE &&
                     s->usb_dac_alsa_fmt == DIJUN_ALSA_FMT_S24_LE) ||
                    (s->ring_sample_fmt == DIJUN_ALSA_FMT_S24_3LE &&
                     s->usb_dac_alsa_fmt == DIJUN_ALSA_FMT_S32_LE &&
                     chunk <= 2048u && s->channels <= 2u))) {
            /* R4-A2 (R4-10 Fix 1 & 4): Native S24_3LE / S32_LE / S32->S24_LE / S24_3LE->S32_LE
             * PATH B on USB headset: zero 16-bit truncation, unconditional bypass of speaker
             * SpatialDap/DSP, software volume & anti-pop mute ramp applied directly in full bit-depth. */
            uint8_t *work_buf = raw_stage;
            uint32_t work_bpf = bpf;
            uint32_t work_fmt = s->ring_sample_fmt;
            if (s->ring_sample_fmt == DIJUN_ALSA_FMT_S24_3LE &&
                s->usb_dac_alsa_fmt == DIJUN_ALSA_FMT_S32_LE) {
                /* Zero-truncation S24_3LE -> S32_LE widening across hardware format fallback */
                size_t n_smp = (size_t)chunk * s->channels;
                for (size_t i = 0u; i < n_smp; i++) {
                    const uint8_t *p3 = raw_stage + i * 3u;
                    uint32_t u32 = ((uint32_t)p3[0] << 8u) |
                                   ((uint32_t)p3[1] << 16u) |
                                   ((uint32_t)p3[2] << 24u);
                    int32_t s32 = 0;
                    memcpy(&s32, &u32, sizeof(s32));
                    usb_s32_stage[i] = s32;
                }
                work_buf = (uint8_t *)usb_s32_stage;
                work_bpf = s->channels * 4u;
                work_fmt = DIJUN_ALSA_FMT_S32_LE;
            }
            size_t n_bytes = (size_t)chunk * work_bpf;
            s->pop_guard_ramp_hold_frames = 0u;
            if (__atomic_load_n(&s->muted, __ATOMIC_ACQUIRE) || s->volume_q20 == 0u) {
                memset(work_buf, 0, n_bytes);
                blk_peak = 0u;
            } else {
                xr_audio_scale_volume_pcm_wire(work_buf, chunk, s->channels, work_bpf,
                                               work_fmt, s->volume_q20, &blk_peak);
                if (!xr_audio_is_dsd_stream(s) &&
                    (s->spk_dsp.mute_ramp.rem_frames > 0u || s->spk_dsp.mute_ramp.gain < 0.9999f)) {
                    xr_audio_apply_mute_ramp_pcm_wire(&s->spk_dsp.mute_ramp, work_buf, chunk,
                                                      s->channels, work_bpf, work_fmt);
                }
                if (work_fmt == DIJUN_ALSA_FMT_S32_LE && s->usb_dac_alsa_fmt == DIJUN_ALSA_FMT_S24_LE) {
                    /* Convert left-aligned VDI S32_LE -> ALSA right-aligned sign-extended S24_LE */
                    xr_usb_dac_pack_s32_to_s24_le(work_buf, work_buf, (size_t)chunk * s->channels);
                }
            }
            hw_frames = chunk;
            pcm_write_ptr = work_buf;
            usb_wire_bpf = work_bpf;
        } else {
            /* PATH B: Standard S16_LE pipeline (+ 24/32-bit live unpack on hot USB->card0 fallback
             * + 88.2k..384k -> 48kHz anti-aliased SRC when s->sample_rate != hw_sr) */
            int16_t *in_s16 = (int16_t *)raw_stage;
            if (s->bit_width != 16u || s->ring_sample_fmt != DIJUN_ALSA_FMT_S16_LE) {
                xr_audio_unpack_raw_to_s16(raw_stage, chunk, s->channels,
                                           s->bit_width, s->ring_sample_fmt, unpack_s16);
                in_s16 = unpack_s16;
            }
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
            usb_wire_bpf = s->channels * 2u;

            size_t n_samples = (size_t)hw_frames * s->channels;
            uint32_t ring_flags = __atomic_load_n(&ring->stream_flags, __ATOMIC_ACQUIRE);
            bool is_usb_out = xr_stream_uses_usb_out(s);
            bool spk_protected_route = (!enforce_12db) && (!is_usb_out) &&
                                       (cur_out_route == DIJUN_AUDIO_ROUTE_SPEAKER);
            bool wired_headset_route = is_usb_out ||
                                       (cur_out_route == DIJUN_AUDIO_ROUTE_WIRED_HEADSET ||
                                        cur_out_route == DIJUN_AUDIO_ROUTE_WIRED_HEADPHN ||
                                        cur_out_route == DIJUN_AUDIO_ROUTE_USB_HEADSET);
            bool bridge_owns_single_dsp = ((ring_flags & DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP) != 0u);
            bool used_lookahead = false;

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

                if (!is_usb_out && cur_out_route == DIJUN_AUDIO_ROUTE_SPEAKER) {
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
                     *    (Bottom <= 18400 / Top <= 15200, zero flat-top clipping).
                     *    b000027 Track-4: Honor legacy VDI_SPEAKER_COND across ALL volume levels
                     *    (not only volume_q20 >= 1000000u) to prevent double-limiting at mid-volumes. */
                    bool vdi_full_cond = (!bridge_owns_single_dsp) &&
                                         ((ring_flags & DIJUN_AUDIO_FLAG_VDI_SPEAKER_COND) != 0u);
                    if (!vdi_full_cond) {
                        dijun_spk_apply_dyn_peq_s16(&s->spk_dsp, stage_buf, hw_frames,
                                                    hw_sr, s->channels);
                        uint64_t sl = dijun_spk_apply_lookahead_limiter_s16(&s->spk_dsp, stage_buf, hw_frames,
                                                                            hw_sr, s->channels,
                                                                            true, &blk_peak);
                        used_lookahead = true;
                        s->limiter_env_gain = s->spk_dsp.env_gain;
                        if (sl > 0) ctx->stat_soft_limited_samples += sl;
                    } else {
                        /* Legacy VDI already applied HPF/trim + dyn_peq + lookahead soft-limiter:
                         * enforce only non-distorting hard ceiling safety clamp so samples inside
                         * [knee..ceiling] pass bit-exact without double-limiting. */
                        uint64_t sl = 0u;
                        for (size_t f = 0; f < hw_frames; f++) {
                            int16_t *fr = stage_buf + f * s->channels;
                            for (uint32_t c = 0; c < s->channels; c++) {
                                const int32_t ceil_s16 = (s->channels == 2u && c == 0u)
                                                             ? DIJUN_SPK_TOP_SOFT_CEIL_S16
                                                             : DIJUN_SPK_SOFT_CEIL_S16;
                                int32_t v = (int32_t)fr[c];
                                if (v > ceil_s16) {
                                    fr[c] = (int16_t)ceil_s16;
                                    v = ceil_s16;
                                    sl++;
                                } else if (v < -ceil_s16) {
                                    fr[c] = (int16_t)(-ceil_s16);
                                    v = -ceil_s16;
                                    sl++;
                                }
                                uint32_t av = (uint32_t)(v < 0 ? -v : v);
                                if (av > blk_peak) blk_peak = av;
                            }
                        }
                        s->limiter_env_gain = s->spk_dsp.env_gain;
                        if (sl > 0) ctx->stat_soft_limited_samples += sl;
                    }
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
                    used_lookahead = true;
                    s->limiter_env_gain = s->spk_dsp.env_gain;
                    if (sl > 0) ctx->stat_soft_limited_samples += sl;
                    if (blk_peak > ctx->stat_max_speaker_peak) ctx->stat_max_speaker_peak = blk_peak;
                } else if (wired_headset_route) {
                    /* R4-A2 (R4-10 Fix 1): Unconditionally bypass speaker-tuned SpatialDap Spatial
                     * (Side*1.28 + -0.08 crosstalk cancellation + +22%/+18%/+16% IIR) on ALL
                     * headset/headphone routes (USB_HEADSET / WIRED_HEADSET / WIRED_HEADPHN),
                     * regardless of usb_dac_bit_perfect=0/1 or sound_mode=spatial_dap. */
                    xr_spatial_dap_process_s16(&ctx->spatial_dap, stage_buf, hw_frames,
                                         hw_sr, s->channels,
                                         true /* bypass_route */);
                    for (size_t i = 0; i < n_samples; i++) {
                        int32_t m = stage_buf[i] < 0 ? -stage_buf[i] : stage_buf[i];
                        if ((uint32_t)m > blk_peak) blk_peak = (uint32_t)m;
                    }
                } else {
                    /* DP-1 (both bit-exact and non-bit-exact SRC fallback) / Earpiece / BT symmetric
                     * pass-through: NEVER reuse the asymmetric CS35L43 speaker limiter (-8.5/-6.0 dBFS
                     * calibrated for +5.0 dB DSP1 boost) on external DP sinks without DSP1 gain. */
                    if (cur_out_route != DIJUN_AUDIO_ROUTE_SPEAKER && s->spk_dsp.initialized) {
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

            /* 6. Click-free >=30ms anti-pop mute/unmute ramp across hotplug & route transitions.
             * Synchronize across the 1.0ms speaker lookahead delay when freshly reset so the very
             * first emerging non-zero sample begins at gain = 1 / fade_frames (zero step pop). */
            if (hw_frames > 0u) {
                uint32_t hold = 0u;
                if (!used_lookahead) {
                    s->pop_guard_ramp_hold_frames = 0u;
                } else if (s->pop_guard_ramp_hold_frames > 0u) {
                    hold = (hw_frames < s->pop_guard_ramp_hold_frames) ? hw_frames : s->pop_guard_ramp_hold_frames;
                    memset(stage_buf, 0, (size_t)hold * s->channels * sizeof(int16_t));
                    s->pop_guard_ramp_hold_frames -= hold;
                }
                if (hw_frames > hold) {
                    dijun_mute_ramp_apply_s16(&s->spk_dsp.mute_ramp,
                                              stage_buf + (size_t)hold * s->channels,
                                              hw_frames - hold, s->channels);
                }
                if (hold > 0u || s->spk_dsp.mute_ramp.rem_frames > 0u || s->spk_dsp.mute_ramp.gain < 0.9999f) {
                    blk_peak = 0u;
                    for (size_t i = 0; i < n_samples; i++) {
                        int32_t m = stage_buf[i] < 0 ? -stage_buf[i] : stage_buf[i];
                        if ((uint32_t)m > blk_peak) blk_peak = (uint32_t)m;
                    }
                }
            }

            /* R4-A2 (R4-10 Fix 4): UB-free S16 -> native S32_LE / S24_3LE / S24_LE USB DAC wire widening */
            if (s->usb_dac_card_idx >= 1 && hw_frames > 0u && hw_frames <= 2048u && s->channels <= 2u) {
                if (s->usb_dac_alsa_fmt == DIJUN_ALSA_FMT_S32_LE) {
                    for (size_t i = 0; i < n_samples; i++) {
                        uint32_t u32 = ((uint32_t)(uint16_t)stage_buf[i]) << 16u;
                        int32_t s32 = 0;
                        memcpy(&s32, &u32, sizeof(s32));
                        usb_s32_stage[i] = s32;
                    }
                    pcm_write_ptr = usb_s32_stage;
                    usb_wire_bpf = s->channels * 4u;
                } else if (s->usb_dac_alsa_fmt == DIJUN_ALSA_FMT_S24_3LE) {
                    uint8_t *dst24 = (uint8_t *)usb_s32_stage;
                    for (size_t i = 0; i < n_samples; i++) {
                        uint16_t u16 = (uint16_t)stage_buf[i];
                        dst24[i * 3u + 0u] = 0u;
                        dst24[i * 3u + 1u] = (uint8_t)(u16 & 0xFFu);
                        dst24[i * 3u + 2u] = (uint8_t)((u16 >> 8u) & 0xFFu);
                    }
                    pcm_write_ptr = dst24;
                    usb_wire_bpf = s->channels * 3u;
                } else if (s->usb_dac_alsa_fmt == DIJUN_ALSA_FMT_S24_LE) {
                    for (size_t i = 0; i < n_samples; i++) {
                        uint32_t u32 = ((uint32_t)(int32_t)stage_buf[i]) << 8u;
                        int32_t s24 = 0;
                        memcpy(&s24, &u32, sizeof(s24));
                        usb_s32_stage[i] = s24;
                    }
                    pcm_write_ptr = usb_s32_stage;
                    usb_wire_bpf = s->channels * 4u;
                }
            }
        }

        uint32_t prev_peak = __atomic_load_n(&ring->peak_abs_s16, __ATOMIC_RELAXED);
        if (blk_peak > prev_peak)
            __atomic_store_n(&ring->peak_abs_s16, blk_peak, __ATOMIC_RELAXED);

        int write_rc = 0;
        if (!s->bit_perfect_active && s->usb_dac_fd >= 0 && hw_frames > 0u) {
            uint32_t wrote_now = 0u;
            bool io_retired = false;
            int irc = xr_audio_render_usb_write_locked(ctx, s, pcm_write_ptr, hw_frames, usb_wire_bpf,
                                                       &wrote_now, &io_retired);
            if (io_retired || !s->in_use || !__atomic_load_n(&s->running, __ATOMIC_ACQUIRE) ||
                s->paused || s->render_epoch != my_epoch) {
                if (irc == 0) {
                    done += chunk;
                } else if (wrote_now > 0u) {
                    uint32_t adv = (hw_frames == chunk)
                                       ? ((wrote_now <= chunk) ? wrote_now : chunk)
                                       : (uint32_t)(((uint64_t)wrote_now * chunk) / hw_frames);
                    if (adv > chunk) adv = chunk;
                    done += adv;
                }
                goto finish_fenced;
            }
            if (irc < 0) {
                if (!chunk_usb_fallback_retried && xr_is_usb_unplug_error(irc) &&
                    xr_audio_inline_fallback_usb_to_card0_locked(ctx, s, irc)) {
                    /* R3.5.7-C (3b): Pre-roll is already emitted on card0; DROP the interrupted
                     * USB chunk rather than replaying full-scale interrupted audio on speaker. */
                    my_epoch = s->render_epoch;
                    s->pop_guard_dropped_frames += chunk;
                    ctx->stat_pop_guard_dropped_frames += chunk;
                    done += chunk;
                    chunk_usb_fallback_retried = true;
                    cur_out_route = __atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE);
                    enforce_12db = (!s->bit_perfect_active) &&
                                   (!xr_stream_uses_usb_out(s)) &&
                                   (cur_out_route == DIJUN_AUDIO_ROUTE_SPEAKER) &&
                                   !(ctx->dsp_hw_verified && ctx->smartpa_protected);
                    if (cur_out_route == DIJUN_AUDIO_ROUTE_DP_AUX) {
                        refresh_dp_audio_policy_if_changed(ctx, false);
                    }
                    continue;
                }
                if (xr_is_usb_unplug_error(irc) && xr_stream_uses_usb_out(s)) {
                    xr_audio_detach_dead_usb_stream(ctx, s, true);
                } else if (wrote_now > 0u) {
                    /* Commit exact partial frames already accepted by ALSA to avoid duplicate replay */
                    uint32_t adv = (hw_frames == chunk)
                                       ? ((wrote_now <= chunk) ? wrote_now : chunk)
                                       : (uint32_t)(((uint64_t)wrote_now * chunk) / hw_frames);
                    if (adv > chunk) adv = chunk;
                    done += adv;
                }
                uint64_t cur_rd = xr_ring_advance_read_monotonic(ring, rd + done);
                uint64_t cur_wr = __atomic_load_n(&ring->write_frames, __ATOMIC_ACQUIRE);
                s->total_frames += done;
                ctx->stat_rendered_frames += done;
                resp->processed_frames = done;
                resp->avail_frames = (cur_wr > cur_rd) ? (uint32_t)(cur_wr - cur_rd) : 0u;
                resp->total_frames = s->total_frames;
                return irc;
            }
        } else if (!bp_write_done && s->tinyalsa_pcm && ctx->fn_pcm_writei && hw_frames > 0u) {
            bool was_usb_out = xr_stream_uses_usb_out(s);
            bool was_bp = s->bit_perfect_active;
            int werr0 = 0;
            bool io_retired = false;
            int wrc = xr_audio_render_pcm_writei_locked(ctx, s, pcm_write_ptr, hw_frames,
                                                        &werr0, &io_retired);
            if (io_retired || !s->in_use || !__atomic_load_n(&s->running, __ATOMIC_ACQUIRE) ||
                s->paused || s->render_epoch != my_epoch) {
                if (wrc >= 0) done += chunk;
                goto finish_fenced;
            }
            bool card0_call_transient =
                (!was_usb_out) &&
                (wrc == -ESTRPIPE || werr0 == ESTRPIPE ||
                 ((wrc == -EIO || werr0 == EIO) &&
                  (__atomic_load_n(&ctx->call_mode, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_MODE_IN_CALL ||
                   xr_audio_is_aidl_incall_owned(ctx))));
            /* R8-r5 Fix 5: Allow bounded single pcm_prepare + retry on non-call card0 -EIO
             * without masking persistent -EIO or incrementing stat_card0_call_eio_recovers. */
            bool card0_noncall_eio_retry =
                (!was_usb_out) &&
                (wrc == -EIO || werr0 == EIO) &&
                !card0_call_transient;
            int werr = werr0;
            if (wrc < 0 && ctx->fn_pcm_prepare &&
                (wrc == -EPIPE || werr0 == EPIPE || card0_call_transient || card0_noncall_eio_retry)) {
                if (s->dp_mi2s0_active) {
                    (void)xr_audio_write_dp_mi2s0_kctl(ctx, s->dp_be_rate_hz, s->dp_be_bits,
                                                       s->dp_be_ch, s->dp_be_pcm_fmt);
                }
                int prc = xr_audio_render_pcm_prepare_locked(ctx, s, &io_retired);
                if (io_retired || !s->in_use || !__atomic_load_n(&s->running, __ATOMIC_ACQUIRE) ||
                    s->paused || s->render_epoch != my_epoch) {
                    goto finish_fenced;
                }
                if (prc == 0 || !card0_noncall_eio_retry) {
                    werr = 0;
                    wrc = xr_audio_render_pcm_writei_locked(ctx, s, pcm_write_ptr, hw_frames,
                                                            &werr, &io_retired);
                    if (io_retired || !s->in_use || !__atomic_load_n(&s->running, __ATOMIC_ACQUIRE) ||
                        s->paused || s->render_epoch != my_epoch) {
                        if (wrc >= 0) done += chunk;
                        goto finish_fenced;
                    }
                }
                if (card0_noncall_eio_retry) {
                    if (wrc >= 0) {
                        bridge_diag_logf("pcm_writei card0_eio_retry_ok sid=%u dev=%u frames=%u ret=%d",
                                         s->stream_id, s->pcm_device_id, chunk, wrc);
                    } else {
                        bridge_diag_logf("pcm_writei card0_eio_retry_fail sid=%u dev=%u frames=%u prc=%d ret=%d errno=%d",
                                         s->stream_id, s->pcm_device_id, chunk, prc, wrc, werr);
                    }
                } else if (wrc >= 0 && card0_call_transient) {
                    __atomic_fetch_add(&ctx->stat_card0_call_eio_recovers, 1ull, __ATOMIC_RELAXED);
                }
            }
            if (wrc < 0) {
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
                if (xr_stream_uses_usb_out(s) && xr_is_usb_unplug_error(write_rc)) {
                    if (!chunk_usb_fallback_retried &&
                        xr_audio_inline_fallback_usb_to_card0_locked(ctx, s, write_rc)) {
                        /* R3.5.7-C (3b): Pre-roll is already emitted on card0; DROP the interrupted
                         * USB chunk rather than replaying full-scale interrupted audio on speaker. */
                        my_epoch = s->render_epoch;
                        s->pop_guard_dropped_frames += chunk;
                        ctx->stat_pop_guard_dropped_frames += chunk;
                        done += chunk;
                        chunk_usb_fallback_retried = true;
                        cur_out_route = __atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE);
                        enforce_12db = (!s->bit_perfect_active) &&
                                       (!xr_stream_uses_usb_out(s)) &&
                                       (cur_out_route == DIJUN_AUDIO_ROUTE_SPEAKER) &&
                                       !(ctx->dsp_hw_verified && ctx->smartpa_protected);
                        if (cur_out_route == DIJUN_AUDIO_ROUTE_DP_AUX) {
                            refresh_dp_audio_policy_if_changed(ctx, false);
                        }
                        continue;
                    }
                    xr_audio_detach_dead_usb_stream(ctx, s, true);
                }
                uint64_t cur_rd = xr_ring_advance_read_monotonic(ring, rd + done);
                uint64_t cur_wr = __atomic_load_n(&ring->write_frames, __ATOMIC_ACQUIRE);
                s->total_frames += done;
                ctx->stat_rendered_frames += done;
                resp->processed_frames = done;
                resp->avail_frames = (cur_wr > cur_rd) ? (uint32_t)(cur_wr - cur_rd) : 0u;
                resp->total_frames = s->total_frames;
                return write_rc;
            }
            if (was_bp) {
                size_t n_bytes = (size_t)chunk * bpf;
                s->bit_perfect_crc32 = xr_crc32_update(s->bit_perfect_crc32, raw_stage, n_bytes);
                s->bit_perfect_bytes_tx += n_bytes;
                ctx->stat_bit_perfect_frames += chunk;
            }
            if (!s->first_write_logged) {
                s->first_write_logged = true;
                bridge_diag_logf("pcm_writei first_ok sid=%u dev=%u frames=%u ret=%d peak=%u guard12db=%d bp=%d",
                                 s->stream_id, s->pcm_device_id, chunk, wrc, blk_peak,
                                 (int)enforce_12db, (int)s->bit_perfect_active);
            }
            /* Mod04 C8: Non-blocking bounded delayed re-probe (every 50 ms, max 6 attempts = 300 ms).
             * Preserves pre_pmu_armed (PCM Source=DSP) + 10 dB clamp across retries without usleep. */
            if (!ctx->mock_mode && !s->is_capture && !was_bp &&
                __atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_SPEAKER &&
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
                        if (!s->bit_perfect_active && !s->dp_bit_exact_active) {
                            xr_audio_sync_smartpa_flags(ctx, false, false, false, &s->stream_flags);
                            if (s->ring) {
                                uint32_t cur_rf = __atomic_load_n(&s->ring->stream_flags, __ATOMIC_ACQUIRE);
                                uint32_t new_rf = (cur_rf & ~DIJUN_AUDIO_FLAG_LIMITER_12DB) | DIJUN_AUDIO_FLAG_SMARTPA_OK;
                                __atomic_store_n(&s->ring->stream_flags, new_rf, __ATOMIC_RELEASE);
                            }
                        }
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
        chunk_usb_fallback_retried = false;
    }

    if (s->in_use && s->bit_perfect_active && s->bp_preroute_drain_pending &&
        !xr_audio_is_dsd_stream(s) && s->spk_dsp.mute_ramp.rem_frames == 0u &&
        s->spk_dsp.mute_ramp.target < 0.001f && s->render_epoch == my_epoch) {
        s->bp_preroute_drain_pending = false;
        xr_audio_write_bp_zero_period_locked(ctx, s, my_epoch);
    }

    {
        uint64_t cur_rd = xr_ring_advance_read_monotonic(ring, rd + done);
        uint64_t cur_wr = __atomic_load_n(&ring->write_frames, __ATOMIC_ACQUIRE);
        s->total_frames += done;
        ctx->stat_rendered_frames += done;

        uint64_t wake_val = 1;
        (void)write(s->evt_fd, &wake_val, sizeof(wake_val));

        resp->processed_frames = done;
        resp->avail_frames = (cur_wr > cur_rd) ? (uint32_t)(cur_wr - cur_rd) : 0u;
        resp->total_frames = s->total_frames;
        return 0;
    }

finish_fenced:
    {
        uint64_t cur_rd = xr_ring_advance_read_monotonic(ring, rd + done);
        uint64_t cur_wr = __atomic_load_n(&ring->write_frames, __ATOMIC_ACQUIRE);
        s->total_frames += done;
        ctx->stat_rendered_frames += done;
        if (done > 0u && s->evt_fd >= 0) {
            uint64_t wake_val = 1;
            (void)write(s->evt_fd, &wake_val, sizeof(wake_val));
        }
        resp->processed_frames = done;
        resp->avail_frames = (cur_wr > cur_rd) ? (uint32_t)(cur_wr - cur_rd) : 0u;
        resp->total_frames = s->total_frames;
        if (!s->in_use || !__atomic_load_n(&s->running, __ATOMIC_ACQUIRE) || s->paused) {
            return -EPIPE;
        }
        if (xr_audio_is_dsd_stream(s) && !s->tinyalsa_pcm && s->usb_dac_fd < 0) {
            return -ENODEV;
        }
        return 0;
    }
}

int xr_audio_commit_render(struct xr_audio_ctx *ctx, uint32_t stream_id,
                           uint32_t max_frames, struct dijun_audio_xfer_resp *resp) {
    if (!ctx || !ctx->initialized || !resp) return -EINVAL;
    memset(resp, 0, sizeof(*resp));
    pthread_mutex_lock(&ctx->stream_lock);
    struct xr_audio_stream *s = find_stream(ctx, stream_id);
    while (s && !s->is_capture && s->render_inflight) {
        pthread_cond_wait(&ctx->render_inflight_cv, &ctx->stream_lock);
        s = find_stream(ctx, stream_id);
    }
    if (!s || s->is_capture || !s->ring ||
        __atomic_load_n(&ctx->render_io_abort_all, __ATOMIC_ACQUIRE)) {
        pthread_mutex_unlock(&ctx->stream_lock);
        return (!s || s->is_capture || !s->ring) ? -EINVAL : -EPIPE;
    }
    s->render_inflight = true;
    s->render_io_pcm = NULL;
    s->render_io_pcm_close_pending = false;
    s->render_io_usb_fd = -1;
    s->render_io_is_card0 = false;
    s->render_io_card0_dev = 0u;
    __atomic_store_n(&s->render_io_abort, false, __ATOMIC_RELEASE);
    __atomic_store_n(&s->render_io_usb_fd_close_pending, false, __ATOMIC_RELEASE);
    int rc = xr_audio_commit_render_locked(ctx, s, max_frames, resp);
    while (s->render_io_pin_cnt > 0u) {
        pthread_cond_wait(&ctx->render_inflight_cv, &ctx->stream_lock);
    }
    s->render_io_is_card0 = false;
    s->render_io_card0_dev = 0u;
    s->render_inflight = false;
    pthread_cond_broadcast(&ctx->render_inflight_cv);
    pthread_mutex_unlock(&ctx->stream_lock);
    xr_audio_bt_spat_notify_route_or_mode(ctx);
    return rc;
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
                                       const uint32_t peer_epochs[XR_MAX_AUDIO_STREAMS],
                                       const uint8_t *raw_samples,
                                       uint32_t raw_ch,
                                       uint32_t raw_bits,
                                       uint32_t raw_rate,
                                       const uint8_t *packed_samples,
                                       uint32_t hw_frames) {
    if (hw_frames == 0u || hw_frames > XR_AUDIO_CAP_STAGE_FRAMES) return;
    _Alignas(4) uint8_t peer_stage[XR_AUDIO_CAP_STAGE_FRAMES * XR_AUDIO_CAP_MAX_CH * 4u];
    int16_t peer_decim[XR_AUDIO_CAP_DECIM_MAX_OUT * XR_AUDIO_CAP_MAX_CH];
    for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
        struct xr_audio_stream *p = &ctx->streams[i];
        if (peer_epochs != NULL && (peer_epochs[i] == 0u || p->cap_epoch != peer_epochs[i])) {
            if (p != src && p->in_use && p->is_capture && p->uses_shared_cap &&
                peer_epochs[i] != 0u && p->cap_epoch != peer_epochs[i]) {
                ctx->stat_cap_peer_epoch_drops++;
            }
            continue;
        }
        if (p == src || !p->in_use || !p->is_capture || p->cap_inflight ||
            !__atomic_load_n(&p->running, __ATOMIC_ACQUIRE) || p->paused ||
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
            uint32_t cap_out = (pfree < XR_AUDIO_CAP_DECIM_MAX_OUT) ? pfree : XR_AUDIO_CAP_DECIM_MAX_OUT;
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

/* Bounded capture PCM recovery (caller MUST hold ctx->cap_hw_lock when s->uses_shared_cap is true):
 * re-applies ALSA input mixer/XML route and safely closes/reopens the underlying tinyalsa capture
 * handle while keeping every shared-capture peer pointer consistent (zero UAF). */
static bool xr_audio_recover_capture_pcm_locked(struct xr_audio_ctx *ctx, struct xr_audio_stream *s) {
    if (!ctx || !s || !ctx->fn_pcm_open || !ctx->fn_pcm_is_ready) return false;
    uint32_t dev = s->uses_shared_cap ? ctx->shared_cap_dev : s->pcm_device_id;
    uint32_t hw_rate = s->uses_shared_cap ? ctx->shared_cap_rate : (s->hw_sample_rate ? s->hw_sample_rate : s->sample_rate);
    uint32_t hw_ch = s->uses_shared_cap ? ctx->shared_cap_ch : s->channels;
    if (hw_rate == 0u) hw_rate = 48000u;
    if (hw_ch < 1u || hw_ch > XR_AUDIO_CAP_MAX_CH) hw_ch = 2u;

    if (!s->is_incall_rec && !xr_audio_is_aidl_incall_owned(ctx) && s->usb_adc_card_idx < 1) {
        reset_xml_route_in(ctx);
        apply_xml_route_in_for_dev(ctx, dev,
                                   in_route_to_xml_path_for_dev(ctx->active_in_route, dev, false),
                                   in_route_to_dev_path(ctx->active_in_route));
    }

    /* Close old handle and null every shared peer pointer FIRST so zero dangling pointer can survive. */
    if (s->uses_shared_cap) {
        void *old_pcm = ctx->shared_cap_pcm;
        ctx->shared_cap_pcm = NULL;
        for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
            if (ctx->streams[i].in_use && ctx->streams[i].is_capture &&
                ctx->streams[i].uses_shared_cap) {
                ctx->streams[i].tinyalsa_pcm = NULL;
            }
        }
        if (old_pcm && ctx->fn_pcm_close) {
            ctx->fn_pcm_close(old_pcm);
        }
    } else if (s->tinyalsa_pcm) {
        void *old_pcm = s->tinyalsa_pcm;
        s->tinyalsa_pcm = NULL;
        if (ctx->fn_pcm_close) {
            ctx->fn_pcm_close(old_pcm);
        }
    }

    struct tinyalsa_pcm_config pcfg;
    memset(&pcfg, 0, sizeof(pcfg));
    pcfg.channels = hw_ch;
    pcfg.rate = hw_rate;
    bool low_lat = ((s->stream_flags & DIJUN_AUDIO_FLAG_LOW_LATENCY) != 0u) && (dev == 1u);
    pcfg.period_size = low_lat ? (hw_rate / 200u) : (hw_rate / 50u);
    if (pcfg.period_size < 16u) pcfg.period_size = 16u;
    pcfg.period_count = 4u;
    pcfg.format = TINYALSA_PCM_FORMAT_S16;

    errno = 0;
    void *new_pcm = ctx->fn_pcm_open(0, dev, TINYALSA_PCM_IN, &pcfg);
    int saved_errno = errno;
    if (new_pcm && ctx->fn_pcm_is_ready(new_pcm)) {
        if (s->uses_shared_cap) {
            ctx->shared_cap_pcm = new_pcm;
            ctx->shared_cap_period_frames = pcfg.period_size;
            for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
                if (ctx->streams[i].in_use && ctx->streams[i].is_capture &&
                    ctx->streams[i].uses_shared_cap) {
                    ctx->streams[i].tinyalsa_pcm = new_pcm;
                    ctx->streams[i].cap_period_frames = pcfg.period_size;
                }
            }
            ctx->shared_cap_err_streak = 0u;
        } else {
            s->tinyalsa_pcm = new_pcm;
            s->cap_period_frames = pcfg.period_size;
            s->cap_err_streak = 0u;
        }
        bridge_diag_logf("pcm_capture_reopen ok dev=%u hw_rate=%u ch=%u shared=%d route=%u",
                         dev, hw_rate, hw_ch, s->uses_shared_cap ? 1 : 0, ctx->active_in_route);
        return true;
    }

    const char *err_str = (new_pcm && ctx->fn_pcm_get_error)
                              ? ctx->fn_pcm_get_error(new_pcm)
                              : (saved_errno ? strerror(saved_errno) : "pcm_open_null");
    if (!err_str || err_str[0] == '\0') err_str = "unknown";
    bridge_diag_logf("pcm_capture_reopen fail dev=%u hw_rate=%u ch=%u shared=%d errno=%d err=%s",
                     dev, hw_rate, hw_ch, s->uses_shared_cap ? 1 : 0, saved_errno, err_str);
    if (new_pcm && ctx->fn_pcm_close) {
        ctx->fn_pcm_close(new_pcm);
    }
    return false;
}

/* Bounded capture read helper: when tinyalsa pcm_wait() is available, ensures the capture
 * stream is started non-blockingly and waits at most XR_AUDIO_CAP_START_WAIT_MS (80ms on cold
 * start) / XR_AUDIO_CAP_WAIT_MS (60ms steady state) for kernel DMA readiness before calling
 * pcm_readi(). Paired with hw_chunk <= cap_period_frames so pcm_readi() never blocks unboundedly
 * inside kernel wait_for_avail() and never starves concurrent speaker playback (dev=1 -EIO). */
static int xr_audio_bounded_pcm_readi(struct xr_audio_ctx *ctx, void *pcm,
                                      void *buf, uint32_t frames, int *out_errno) {
    if (out_errno) *out_errno = 0;
    if (!ctx || !pcm || !buf || frames == 0u || !ctx->fn_pcm_readi) {
        if (out_errno) *out_errno = EINVAL;
        return -EINVAL;
    }
    if (ctx->fn_pcm_wait) {
        int st = ctx->fn_pcm_state ? ctx->fn_pcm_state(pcm) : 3;
        bool cold_start = false;
        if ((st == 4 /* XRUN */ || st == 7 /* SUSPENDED */) && ctx->fn_pcm_prepare) {
            (void)ctx->fn_pcm_prepare(pcm);
            st = ctx->fn_pcm_state ? ctx->fn_pcm_state(pcm) : 2;
            cold_start = true;
        }
        if ((st == 1 /* SETUP */ || st == 2 /* PREPARED */) && ctx->fn_pcm_start) {
            cold_start = true;
            errno = 0;
            int src = ctx->fn_pcm_start(pcm);
            if (src < 0) {
                int e = errno;
                if (out_errno) *out_errno = e ? e : EIO;
                return (src < -1) ? src : (e ? -e : -EIO);
            }
        }
        int wait_ms = cold_start ? XR_AUDIO_CAP_START_WAIT_MS : XR_AUDIO_CAP_WAIT_MS;
        errno = 0;
        int wrc = ctx->fn_pcm_wait(pcm, wait_ms);
        int werr = errno;
        if (wrc < 0 && ctx->fn_pcm_prepare &&
            (wrc == -EPIPE || wrc == -ESTRPIPE || werr == EPIPE || werr == ESTRPIPE)) {
            (void)ctx->fn_pcm_prepare(pcm);
            if (ctx->fn_pcm_start) (void)ctx->fn_pcm_start(pcm);
            errno = 0;
            wrc = ctx->fn_pcm_wait(pcm, XR_AUDIO_CAP_START_WAIT_MS);
            werr = errno;
        }
        if (wrc == 0) {
            if (out_errno) *out_errno = ETIMEDOUT;
            return -ETIMEDOUT;
        }
        if (wrc < 0) {
            if (out_errno) *out_errno = werr ? werr : ((wrc < -1 && wrc >= -4095) ? -wrc : EIO);
            return (wrc < -1 && wrc >= -4095) ? wrc : (werr ? -werr : -EIO);
        }
    }
    errno = 0;
    int n_read = ctx->fn_pcm_readi(pcm, buf, frames);
    int rerr = errno;
    if (n_read < 0 && ctx->fn_pcm_prepare &&
        (n_read == -EPIPE || n_read == -ESTRPIPE || n_read == -EBADFD ||
         rerr == EPIPE || rerr == ESTRPIPE || rerr == EBADFD)) {
        (void)ctx->fn_pcm_prepare(pcm);
        if (ctx->fn_pcm_wait && ctx->fn_pcm_start) {
            (void)ctx->fn_pcm_start(pcm);
            int wrc2 = ctx->fn_pcm_wait(pcm, XR_AUDIO_CAP_START_WAIT_MS);
            if (wrc2 == 0) {
                if (out_errno) *out_errno = ETIMEDOUT;
                return -ETIMEDOUT;
            }
            if (wrc2 < 0) {
                if (out_errno) *out_errno = errno ? errno : EIO;
                return (wrc2 < -1 && wrc2 >= -4095) ? wrc2 : -EIO;
            }
        }
        errno = 0;
        n_read = ctx->fn_pcm_readi(pcm, buf, frames);
        rerr = errno;
    }
    if (out_errno) *out_errno = rerr;
    return n_read;
}

/* R3.5.7-H: Lock-split capture pull so blocking hardware DMA waits (pcm_wait 20-80ms or
 * USB ADC ioctl) NEVER hold ctx->stream_lock and NEVER starve concurrent COMMIT_RENDER or
 * SET_ROUTE / SET_CALL_MODE.
 * Strict lock order preserved:
 *   Phase 1: stream_lock (validate, set s->cap_inflight=true, snapshot handle, unlock)
 *   Phase 2: cap_hw_lock ONLY (bounded hardware read into stack buffer, unlock)
 *   Phase 3: stream_lock (optional stream_lock->cap_hw_lock recovery, ring write & fan-out,
 *            clear s->cap_inflight + broadcast cap_inflight_cv, unlock) */
int xr_audio_pull_capture(struct xr_audio_ctx *ctx, uint32_t stream_id,
                          uint32_t req_frames, struct dijun_audio_xfer_resp *resp) {
    if (!ctx || !ctx->initialized || !resp) return -EINVAL;
    pthread_mutex_lock(&ctx->stream_lock);

    struct xr_audio_stream *s = find_stream(ctx, stream_id);
    while (s && s->is_capture && s->cap_inflight) {
        pthread_cond_wait(&ctx->cap_inflight_cv, &ctx->stream_lock);
        s = find_stream(ctx, stream_id);
    }
    if (!s || !s->is_capture || !s->ring) {
        pthread_mutex_unlock(&ctx->stream_lock);
        return -EINVAL;
    }
    if (!__atomic_load_n(&s->running, __ATOMIC_ACQUIRE)) {
        pthread_mutex_unlock(&ctx->stream_lock);
        return -EPIPE;
    }

    uint32_t dst_bits = (s->bit_width == 24u || s->bit_width == 32u) ? s->bit_width : 16u;
    uint32_t bpf = s->bytes_per_frame;
    if (s->channels < 1u || s->channels > XR_AUDIO_CAP_MAX_CH ||
        bpf != s->channels * (dst_bits / 8u) || bpf > 16u ||
        s->shm_bytes <= DIJUN_AUDIO_SHM_HEADER_BYTES) {
        pthread_mutex_unlock(&ctx->stream_lock);
        return -EPROTO;
    }

    struct dijun_audio_shm_ring *ring = s->ring;
    uint32_t cap = (uint32_t)((s->shm_bytes - DIJUN_AUDIO_SHM_HEADER_BYTES) / bpf);
    uint32_t hdr_cap = __atomic_load_n(&ring->capacity_frames, __ATOMIC_RELAXED);
    uint32_t hdr_bpf = __atomic_load_n(&ring->bytes_per_frame, __ATOMIC_RELAXED);
    if (cap < 512u || (cap & (cap - 1u)) != 0u ||
        hdr_cap != cap || hdr_bpf != bpf) {
        pthread_mutex_unlock(&ctx->stream_lock);
        return -EPROTO;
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
        pthread_mutex_unlock(&ctx->stream_lock);
        return 0;
    }
    if (req_frames > 0u && used > 0u && req_frames > used) {
        to_produce = (uint32_t)(req_frames - used);
        if (to_produce > free_space) to_produce = free_space;
    }

    uint8_t *ring_base = (uint8_t *)ring + DIJUN_AUDIO_SHM_HEADER_BYTES;
    _Alignas(4) uint8_t stage_raw[XR_AUDIO_CAP_STAGE_FRAMES * XR_AUDIO_CAP_MAX_CH * 4u];
    _Alignas(4) uint8_t usb_raw[XR_AUDIO_CAP_STAGE_FRAMES * XR_AUDIO_CAP_MAX_CH * 4u];
    int16_t decim_s16[XR_AUDIO_CAP_DECIM_MAX_OUT * XR_AUDIO_CAP_MAX_CH];
    static const int16_t k_sine16[16] = {
        0, 1534, 2834, 3703, 4008, 3703, 2834, 1534,
        0, -1534, -2834, -3703, -4008, -3703, -2834, -1534
    };

    uint32_t decim_ratio = ((s->tinyalsa_pcm || (!ctx->mock_mode && !s->is_incall_rec && s->usb_adc_fd < 0)) &&
                            ctx->fn_pcm_readi)
                               ? xr_cap_decim_ratio(s->hw_sample_rate, s->sample_rate)
                               : 1u;
    uint32_t hw_cap = XR_AUDIO_CAP_STAGE_FRAMES;
    uint32_t period_cap = s->uses_shared_cap ? ctx->shared_cap_period_frames : s->cap_period_frames;
    if (period_cap > 0u && period_cap < hw_cap) {
        hw_cap = period_cap;
    }
    uint32_t max_out_chunk = hw_cap / decim_ratio;
    if (max_out_chunk == 0u) max_out_chunk = 1u;

    s->cap_inflight = true;

    uint32_t my_epoch = s->cap_epoch;
    uint32_t peer_epochs[XR_MAX_AUDIO_STREAMS];
    memset(peer_epochs, 0, sizeof(peer_epochs));
    uint32_t done = 0;
    int cap_fail_rc = 0;
    while (done < to_produce) {
        if (!s->in_use || !__atomic_load_n(&s->running, __ATOMIC_ACQUIRE) ||
            s->cap_epoch != my_epoch) {
            if (s->in_use && s->cap_epoch != my_epoch) ctx->stat_cap_epoch_drops++;
            cap_fail_rc = -EPIPE;
            break;
        }
        if (done > 0u && __atomic_load_n(&ctx->route_switch_waiters, __ATOMIC_ACQUIRE) > 0u) {
            break;
        }
        if (s->uses_shared_cap) {
            for (size_t pi = 0u; pi < XR_MAX_AUDIO_STREAMS; pi++) {
                const struct xr_audio_stream *ps = &ctx->streams[pi];
                if (ps != s && ps->in_use && ps->is_capture && !ps->cap_inflight &&
                    ps->uses_shared_cap && ps->ring &&
                    __atomic_load_n(&ps->running, __ATOMIC_ACQUIRE) && !ps->paused) {
                    peer_epochs[pi] = ps->cap_epoch;
                } else {
                    peer_epochs[pi] = 0u;
                }
            }
        }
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
            int usb_fd = s->usb_adc_fd;
            uint32_t got_hw = 0u;

            pthread_mutex_unlock(&ctx->stream_lock);
            pthread_mutex_lock(&ctx->cap_hw_lock);
            struct stat st;
            if (fstat(usb_fd, &st) == 0 && S_ISREG(st.st_mode)) {
                ssize_t nr = xr_read_small_fd(usb_fd, usb_raw, (size_t)chunk * hw_bpf);
                if (nr > 0) got_hw = (uint32_t)((size_t)nr / hw_bpf);
            } else {
                struct xr_alsa_xferi xf;
                memset(&xf, 0, sizeof(xf));
                xf.buf = usb_raw;
                xf.frames = chunk;
                int irc = ioctl(usb_fd, XR_SNDRV_PCM_IOCTL_READI_FRAMES, &xf);
                if (irc < 0 && errno == EPIPE) {
                    (void)ioctl(usb_fd, XR_SNDRV_PCM_IOCTL_PREPARE);
                    irc = ioctl(usb_fd, XR_SNDRV_PCM_IOCTL_READI_FRAMES, &xf);
                }
                if (irc >= 0 && xf.result > 0) {
                    got_hw = ((uint64_t)xf.result <= chunk) ? (uint32_t)xf.result : chunk;
                }
            }
            pthread_mutex_unlock(&ctx->cap_hw_lock);
            pthread_mutex_lock(&ctx->stream_lock);

            if (!s->in_use || !__atomic_load_n(&s->running, __ATOMIC_ACQUIRE) ||
                s->cap_epoch != my_epoch) {
                if (s->in_use && s->cap_epoch != my_epoch) ctx->stat_cap_epoch_drops++;
                cap_fail_rc = -EPIPE;
                break;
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
        } else if ((s->tinyalsa_pcm != NULL || (!ctx->mock_mode && !s->is_incall_rec)) &&
                   ctx->fn_pcm_readi) {
            if (s->tinyalsa_pcm == NULL) {
                if (s->usb_adc_card_idx < 1) {
                    uint64_t now_ms = br_mono_ms();
                    uint64_t *last_reopen_p = s->uses_shared_cap
                                                  ? &ctx->shared_cap_last_reopen_ms
                                                  : &s->cap_last_reopen_ms;
                    if (*last_reopen_p == 0ull || now_ms >= *last_reopen_p + 2000ull) {
                        *last_reopen_p = now_ms;
                        pthread_mutex_lock(&ctx->cap_hw_lock);
                        (void)xr_audio_recover_capture_pcm_locked(ctx, s);
                        pthread_mutex_unlock(&ctx->cap_hw_lock);
                    }
                }
                if (s->tinyalsa_pcm == NULL) {
                    cap_fail_rc = -ENODEV;
                    break;
                }
            }
            uint32_t hw_ch = (s->usb_adc_card_idx >= 1 && s->usb_adc_hw_ch >= 1u &&
                              s->usb_adc_hw_ch <= XR_AUDIO_CAP_MAX_CH)
                                 ? s->usb_adc_hw_ch
                                 : s->channels;
            uint32_t hw_chunk = chunk * decim_ratio;
            bool is_shared = s->uses_shared_cap;
            void *priv_pcm = is_shared ? NULL : s->tinyalsa_pcm;
            int read_errno = 0;
            int n_read = -ENODEV;

            pthread_mutex_unlock(&ctx->stream_lock);
            pthread_mutex_lock(&ctx->cap_hw_lock);
            /* R3.5.7-H (R2 P0-3): For shared capture streams, ALWAYS read ctx->shared_cap_pcm
             * AFTER acquiring cap_hw_lock so a sibling recover_capture_pcm_locked() can never
             * cause a Use-After-Free on a stale cached handle. */
            void *live_pcm = is_shared ? ctx->shared_cap_pcm : priv_pcm;
            if (live_pcm != NULL) {
                n_read = xr_audio_bounded_pcm_readi(ctx, live_pcm, usb_raw, hw_chunk, &read_errno);
            } else {
                read_errno = ENODEV;
                n_read = -ENODEV;
            }
            pthread_mutex_unlock(&ctx->cap_hw_lock);
            pthread_mutex_lock(&ctx->stream_lock);

            if (!s->in_use || !__atomic_load_n(&s->running, __ATOMIC_ACQUIRE) ||
                s->cap_epoch != my_epoch) {
                if (s->in_use && s->cap_epoch != my_epoch) ctx->stat_cap_epoch_drops++;
                cap_fail_rc = -EPIPE;
                break;
            }
            if (n_read <= 0) {
                uint32_t *streak_p = s->uses_shared_cap
                                         ? &ctx->shared_cap_err_streak
                                         : &s->cap_err_streak;
                uint64_t *last_log_p = s->uses_shared_cap
                                           ? &ctx->shared_cap_last_err_log_ms
                                           : &s->cap_last_err_log_ms;
                uint64_t *last_reopen_p = s->uses_shared_cap
                                              ? &ctx->shared_cap_last_reopen_ms
                                              : &s->cap_last_reopen_ms;
                (*streak_p)++;
                uint64_t now_ms = br_mono_ms();
                if (*streak_p <= 5u || (*streak_p % 25u) == 0u ||
                    *last_log_p == 0ull || now_ms >= *last_log_p + 2000ull) {
                    *last_log_p = now_ms;
                    const char *err_str = (s->tinyalsa_pcm && ctx->fn_pcm_get_error)
                                              ? ctx->fn_pcm_get_error(s->tinyalsa_pcm)
                                              : (read_errno ? strerror(read_errno) : "pcm_readi_zero");
                    if (!err_str || err_str[0] == '\0') err_str = "unknown";
                    bridge_diag_logf("pcm_readi fail dev=%u ret=%d errno=%d err=%s streak=%u route=%u in=%s/%s hw_rate=%u ch=%u hw_chunk=%u",
                                     s->pcm_device_id, n_read, read_errno, err_str, *streak_p,
                                     ctx->active_in_route,
                                     ctx->active_path_in[0] ? ctx->active_path_in : "-",
                                     ctx->active_dev_in[0] ? ctx->active_dev_in : "-",
                                     s->hw_sample_rate, hw_ch, hw_chunk);
                }
                if (*streak_p >= 3u && s->usb_adc_card_idx < 1 &&
                    (*last_reopen_p == 0ull || now_ms >= *last_reopen_p + 2000ull)) {
                    *last_reopen_p = now_ms;
                    pthread_mutex_lock(&ctx->cap_hw_lock);
                    bool reopened = xr_audio_recover_capture_pcm_locked(ctx, s);
                    void *retry_priv_pcm = (reopened && !s->uses_shared_cap) ? s->tinyalsa_pcm : NULL;
                    pthread_mutex_unlock(&ctx->cap_hw_lock);
                    if (reopened) {
                        read_errno = 0;
                        pthread_mutex_unlock(&ctx->stream_lock);
                        pthread_mutex_lock(&ctx->cap_hw_lock);
                        void *retry_live = is_shared ? ctx->shared_cap_pcm : retry_priv_pcm;
                        if (retry_live != NULL) {
                            n_read = xr_audio_bounded_pcm_readi(ctx, retry_live, usb_raw, hw_chunk, &read_errno);
                        } else {
                            read_errno = ENODEV;
                            n_read = -ENODEV;
                        }
                        pthread_mutex_unlock(&ctx->cap_hw_lock);
                        pthread_mutex_lock(&ctx->stream_lock);
                        if (!s->in_use || !__atomic_load_n(&s->running, __ATOMIC_ACQUIRE) ||
                            s->cap_epoch != my_epoch) {
                            if (s->in_use && s->cap_epoch != my_epoch) ctx->stat_cap_epoch_drops++;
                            cap_fail_rc = -EPIPE;
                            break;
                        }
                    }
                }
            }
            if (n_read <= 0) {
                cap_fail_rc = (n_read < 0 && n_read >= -4095)
                                  ? n_read
                                  : ((read_errno > 0) ? -read_errno : -EIO);
                break;
            }
            if (s->uses_shared_cap) {
                ctx->shared_cap_err_streak = 0u;
            } else {
                s->cap_err_streak = 0u;
            }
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
            if (s->uses_shared_cap) {
                xr_fanout_shared_cap_peers(ctx, s, peer_epochs, usb_raw, hw_ch, 16u,
                                           s->hw_sample_rate, (decim_ratio == 1u) ? stage_raw : NULL,
                                           hw_chunk);
            }
        } else if (s->is_incall_rec) {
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
            if (s->uses_shared_cap) {
                xr_fanout_shared_cap_peers(ctx, s, peer_epochs, (const uint8_t *)mock_s16, s->channels,
                                           16u, s->sample_rate, stage_raw, chunk);
            }
        }

        /* R3.5.7-H (R2 P0-3): Re-sample live write_frames/read_frames under stream_lock
         * and publish each chunk immediately so write_frames never rolls backward. */
        uint64_t cur_wr = __atomic_load_n(&ring->write_frames, __ATOMIC_RELAXED);
        uint64_t cur_rd = __atomic_load_n(&ring->read_frames, __ATOMIC_ACQUIRE);
        uint64_t cur_used = (cur_wr >= cur_rd) ? (cur_wr - cur_rd) : 0ull;
        uint32_t cur_free = (cur_used < cap) ? (uint32_t)(cap - cur_used) : 0u;
        uint32_t commit_chunk = (chunk <= cur_free) ? chunk : cur_free;
        if (commit_chunk > 0u) {
            uint32_t idx = (uint32_t)(cur_wr & (cap - 1u));
            uint32_t first = cap - idx;
            if (first > commit_chunk) first = commit_chunk;
            memcpy(ring_base + (size_t)idx * bpf, stage_raw, (size_t)first * bpf);
            if (first < commit_chunk) {
                memcpy(ring_base, stage_raw + (size_t)first * bpf,
                       (size_t)(commit_chunk - first) * bpf);
            }
            __atomic_store_n(&ring->write_frames, cur_wr + commit_chunk, __ATOMIC_RELEASE);
            __atomic_fetch_add(&s->total_frames, (uint64_t)commit_chunk, __ATOMIC_RELAXED);
            __atomic_fetch_add(&ctx->stat_captured_frames, (uint64_t)commit_chunk, __ATOMIC_RELAXED);
            if (s->is_incall_rec) {
                ctx->stat_incall_rec_frames += commit_chunk;
            }
            done += commit_chunk;
        }
        if (commit_chunk < chunk) {
            break;
        }
    }

    int ret_rc = 0;
    uint64_t final_wr = __atomic_load_n(&ring->write_frames, __ATOMIC_RELAXED);
    uint64_t final_rd = __atomic_load_n(&ring->read_frames, __ATOMIC_ACQUIRE);
    uint64_t final_avail = (final_wr >= final_rd) ? (final_wr - final_rd) : 0ull;
    bool epoch_stale = (cap_fail_rc == -EPIPE && (!s->in_use || s->cap_epoch != my_epoch));
    if ((done == 0u || epoch_stale) && cap_fail_rc != 0) {
        resp->processed_frames = 0u;
        resp->avail_frames = (uint32_t)final_avail;
        resp->total_frames = __atomic_load_n(&s->total_frames, __ATOMIC_RELAXED);
        ret_rc = cap_fail_rc;
    } else {
        int evt_fd = s->evt_fd;
        if (evt_fd >= 0) {
            uint64_t wake_val = 1;
            ssize_t ew = write(evt_fd, &wake_val, sizeof(wake_val));
            (void)ew;
        }
        resp->processed_frames = done;
        resp->avail_frames = (uint32_t)final_avail;
        resp->total_frames = __atomic_load_n(&s->total_frames, __ATOMIC_RELAXED);
        ret_rc = 0;
    }

    s->cap_inflight = false;
    pthread_cond_broadcast(&ctx->cap_inflight_cv);
    pthread_mutex_unlock(&ctx->stream_lock);
    return ret_rc;
}

static void xr_cleanup_alsa_incall_fallback_locked(struct xr_audio_ctx *ctx) {
    if (!ctx) return;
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
    __atomic_store_n(&ctx->alsa_fallback_active, false, __ATOMIC_RELEASE);
}

static void xr_activate_alsa_incall_fallback(struct xr_audio_ctx *ctx) {
    if (!ctx) return;
    __atomic_store_n(&ctx->aidl_incall_active, false, __ATOMIC_RELEASE);
    __atomic_store_n(&ctx->bndk_incall_pending, false, __ATOMIC_RELEASE);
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
    __atomic_store_n(&ctx->fk_incall_active, true, __ATOMIC_RELEASE);
    __atomic_store_n(&ctx->alsa_fallback_active, true, __ATOMIC_RELEASE);
    bridge_diag_logf("alsa_incall_fallback active route_out=%u route_in=%u rx_pcm=%d tx_pcm=%d",
                     ctx->active_out_route, ctx->active_in_route,
                     ctx->incall_rx_pcm != NULL ? 1 : 0, ctx->incall_tx_pcm != NULL ? 1 : 0);
}

static void xr_audio_restore_media_routes_after_call_locked(struct xr_audio_ctx *ctx) {
    if (!ctx) return;
    if (has_stream_dir(ctx, false, false)) {
        reset_all_fe_paths_out(ctx);
        ctx->active_dev_out[0] = '\0';
        apply_xml_route_out_all_active(ctx, __atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE));
    } else {
        reset_xml_route_out(ctx);
    }
    if (has_stream_dir(ctx, true, false)) {
        uint32_t cap_dev = xr_audio_active_cap_dev(ctx);
        uint32_t in_rt = __atomic_load_n(&ctx->active_in_route, __ATOMIC_ACQUIRE);
        apply_xml_route_in_for_dev(ctx, cap_dev,
                                   in_route_to_xml_path_for_dev(in_rt, cap_dev, false),
                                   in_route_to_dev_path(in_rt));
    } else {
        reset_xml_route_in(ctx);
    }
}

static void xr_bndk_update_max_rpc_ms(struct xr_audio_ctx *ctx, uint64_t elapsed_ms) {
    uint64_t cur = __atomic_load_n(&ctx->stat_bndk_max_rpc_ms, __ATOMIC_RELAXED);
    while (elapsed_ms > cur &&
           !__atomic_compare_exchange_n(&ctx->stat_bndk_max_rpc_ms, &cur, elapsed_ms,
                                        true, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
    }
}

/* R3.5.7-H async telephony AIDL coordinator worker:
 * - Blocks purely on pthread_cond_wait when idle (0% CPU, zero polling, #10B deep-sleep clean).
 * - Drops bndk_lock BEFORE every Binder RPC so COMMIT_RENDER / SET_ROUTE / SET_CALL_MODE never stall.
 * - Coalesces rapid-fire EARPIECE <-> SPEAKER bursts and deduplicates identical sink_cfg patches.
 * - Re-acquires stream_lock ONLY from a zero-lock state (strict global lock order) on fallback or
 *   post-call media route restoration, with TOCTOU re-validation against current ctx->call_mode. */
static void *xr_bndk_worker_main(void *arg) {
    struct xr_audio_ctx *ctx = (struct xr_audio_ctx *)arg;
    uint64_t last_seen_gen = 0ull;

    for (;;) {
        uint32_t want_mode = DIJUN_AUDIO_MODE_NORMAL;
        uint32_t want_route = DIJUN_AUDIO_ROUTE_SPEAKER;
        uint32_t want_vol = 800000u;
        bool want_mute = false;
        uint32_t dirty = 0u;
        uint64_t snap_gen = 0ull;

        pthread_mutex_lock(&ctx->bndk_lock);
        while (!ctx->bndk_stop && ctx->bndk_dirty_flags == 0u) {
            if (ctx->bndk_busy) {
                ctx->bndk_busy = false;
                pthread_cond_broadcast(&ctx->bndk_idle_cv);
            }
            pthread_cond_wait(&ctx->bndk_cv, &ctx->bndk_lock);
        }
        if (ctx->bndk_stop) {
            ctx->bndk_busy = false;
            pthread_cond_broadcast(&ctx->bndk_idle_cv);
            pthread_mutex_unlock(&ctx->bndk_lock);
            break;
        }
        snap_gen = ctx->bndk_desired_gen;
        if (snap_gen > last_seen_gen + 1ull) {
            __atomic_fetch_add(&ctx->stat_bndk_coalesced, snap_gen - last_seen_gen - 1ull,
                               __ATOMIC_RELAXED);
        }
        last_seen_gen = snap_gen;
        want_mode = ctx->bndk_desired_mode;
        want_route = ctx->bndk_desired_route;
        want_vol = ctx->bndk_desired_voice_vol_q20;
        want_mute = ctx->bndk_desired_mic_muted;
        dirty = ctx->bndk_dirty_flags;
        ctx->bndk_dirty_flags = 0u;
        ctx->bndk_busy = true;
        pthread_mutex_unlock(&ctx->bndk_lock);

        uint64_t t0 = br_mono_ms();
        bool need_fallback = false;
        bool did_exit_aidl_call = false;
        bool ops_injected = (__atomic_load_n(&ctx->bndk_ops, __ATOMIC_ACQUIRE) != NULL);

        if (want_mode == DIJUN_AUDIO_MODE_IN_CALL && !ctx->bndk_worker_in_call) {
            bool ready = xr_bndk_call_ensure_ready(ctx, true);
            if (!ready) {
                need_fallback = true;
            } else {
                /* R3.5.7-H (R2 P1-1): Tear down any prior ALSA dev=6 fallback before bringing
                 * up AIDL telephony so both engines are never active concurrently. */
                if (__atomic_load_n(&ctx->alsa_fallback_active, __ATOMIC_ACQUIRE) &&
                    !__atomic_load_n(&ctx->bndk_stopping, __ATOMIC_ACQUIRE)) {
                    pthread_mutex_lock(&ctx->stream_lock);
                    if (!__atomic_load_n(&ctx->bndk_stopping, __ATOMIC_ACQUIRE) &&
                        __atomic_load_n(&ctx->alsa_fallback_active, __ATOMIC_ACQUIRE)) {
                        xr_cleanup_alsa_incall_fallback_locked(ctx);
                    }
                    pthread_mutex_unlock(&ctx->stream_lock);
                }
                int patch_rc = xr_bndk_call_set_patch(ctx, want_route);
                int mode_rc = (patch_rc == 0)
                                  ? xr_bndk_call_switch_mode(ctx, DIJUN_AUDIO_MODE_IN_CALL)
                                  : -ENOTCONN;
                if (patch_rc == 0 && mode_rc == 0) {
                    (void)xr_bndk_call_set_voice_vol(ctx, (float)want_vol / 1000000.0f);
                    if (want_mute) {
                        (void)xr_bndk_call_set_mic_mute(ctx, true);
                    }
                    ctx->bndk_worker_in_call = true;
                    ctx->bndk_worker_patch_active = true;
                    ctx->bndk_worker_ready_once = true;
                    ctx->bndk_applied_sink_cfg = ops_injected
                                                     ? (int32_t)want_route
                                                     : xr_bndk_resolve_sink_cfg(ctx, want_route);
                    ctx->bndk_applied_voice_vol_q20 = want_vol;
                    ctx->bndk_applied_mic_muted = want_mute;
                    ctx->bndk_worker_applied_mode = DIJUN_AUDIO_MODE_IN_CALL;
                    ctx->bndk_worker_applied_route = want_route;
                    pthread_mutex_lock(&ctx->bndk_lock);
                    ctx->bndk_applied_mode = DIJUN_AUDIO_MODE_IN_CALL;
                    ctx->bndk_applied_route = want_route;
                    pthread_mutex_unlock(&ctx->bndk_lock);
                    __atomic_store_n(&ctx->aidl_incall_active, true, __ATOMIC_RELEASE);
                    __atomic_store_n(&ctx->bndk_incall_pending, false, __ATOMIC_RELEASE);
                    __atomic_store_n(&ctx->fk_incall_active, true, __ATOMIC_RELEASE);
                } else {
                    if (patch_rc == 0) {
                        (void)xr_bndk_call_reset_patch(ctx);
                    }
                    bridge_diag_logf("bndk async IN_CALL incomplete patch_rc=%d mode_rc=%d -> fallback ALSA dev=6",
                                     patch_rc, mode_rc);
                    need_fallback = true;
                }
            }
        } else if (want_mode == DIJUN_AUDIO_MODE_IN_CALL && ctx->bndk_worker_in_call) {
            __atomic_store_n(&ctx->bndk_incall_pending, false, __ATOMIC_RELEASE);
            if ((dirty & XR_BNDK_DIRTY_ROUTE) != 0u) {
                int32_t want_sink = ops_injected
                                        ? (int32_t)want_route
                                        : xr_bndk_resolve_sink_cfg(ctx, want_route);
                bool same_patch = ctx->bndk_worker_patch_active &&
                                  (ctx->bndk_worker_applied_route == want_route) &&
                                  (ops_injected ||
                                   (ctx->active_tel_patch_id > 0 && want_sink > 0 &&
                                    want_sink == ctx->bndk_applied_sink_cfg));
                if (same_patch) {
                    __atomic_fetch_add(&ctx->stat_bndk_dedup_skips, 1ull, __ATOMIC_RELAXED);
                } else {
                    int prc = xr_bndk_call_set_patch(ctx, want_route);
                    if (prc == 0) {
                        ctx->bndk_worker_patch_active = true;
                        ctx->bndk_applied_sink_cfg = ops_injected
                                                         ? (int32_t)want_route
                                                         : xr_bndk_resolve_sink_cfg(ctx, want_route);
                        ctx->bndk_worker_applied_route = want_route;
                        pthread_mutex_lock(&ctx->bndk_lock);
                        ctx->bndk_applied_route = want_route;
                        pthread_mutex_unlock(&ctx->bndk_lock);
                    } else {
                        bridge_diag_logf("bndk async mid-call patch failed route=%u rc=%d -> fallback ALSA dev=6",
                                         want_route, prc);
                        (void)xr_bndk_call_switch_mode(ctx, DIJUN_AUDIO_MODE_NORMAL);
                        (void)xr_bndk_call_reset_patch(ctx);
                        ctx->bndk_worker_in_call = false;
                        ctx->bndk_worker_patch_active = false;
                        ctx->bndk_applied_sink_cfg = 0;
                        ctx->bndk_worker_applied_mode = DIJUN_AUDIO_MODE_NORMAL;
                        ctx->bndk_worker_applied_route = 0u;
                        pthread_mutex_lock(&ctx->bndk_lock);
                        ctx->bndk_applied_mode = DIJUN_AUDIO_MODE_NORMAL;
                        ctx->bndk_applied_route = 0u;
                        pthread_mutex_unlock(&ctx->bndk_lock);
                        need_fallback = true;
                    }
                }
            }
            if (ctx->bndk_worker_in_call && (dirty & XR_BNDK_DIRTY_VOL) != 0u &&
                want_vol != ctx->bndk_applied_voice_vol_q20) {
                if (xr_bndk_call_set_voice_vol(ctx, (float)want_vol / 1000000.0f) == 0) {
                    ctx->bndk_applied_voice_vol_q20 = want_vol;
                }
            }
            if (ctx->bndk_worker_in_call && (dirty & XR_BNDK_DIRTY_MUTE) != 0u &&
                want_mute != ctx->bndk_applied_mic_muted) {
                if (xr_bndk_call_set_mic_mute(ctx, want_mute) == 0) {
                    ctx->bndk_applied_mic_muted = want_mute;
                }
            }
        } else if (want_mode != DIJUN_AUDIO_MODE_IN_CALL && ctx->bndk_worker_in_call) {
            (void)xr_bndk_call_switch_mode(ctx, (int32_t)want_mode);
            (void)xr_bndk_call_reset_patch(ctx);
            ctx->bndk_worker_in_call = false;
            ctx->bndk_worker_patch_active = false;
            ctx->bndk_applied_sink_cfg = 0;
            ctx->bndk_worker_applied_mode = want_mode;
            ctx->bndk_worker_applied_route = 0u;
            pthread_mutex_lock(&ctx->bndk_lock);
            ctx->bndk_applied_mode = want_mode;
            ctx->bndk_applied_route = 0u;
            pthread_mutex_unlock(&ctx->bndk_lock);
            __atomic_store_n(&ctx->aidl_incall_active, false, __ATOMIC_RELEASE);
            __atomic_store_n(&ctx->bndk_incall_pending, false, __ATOMIC_RELEASE);
            did_exit_aidl_call = true;
        } else {
            /* Non-IN_CALL transition (e.g. RINGTONE <-> NORMAL warmup or IN_COMMUNICATION) */
            __atomic_store_n(&ctx->bndk_incall_pending, false, __ATOMIC_RELEASE);
            if ((dirty & XR_BNDK_DIRTY_MODE) != 0u &&
                (want_mode != ctx->bndk_worker_applied_mode || !ctx->bndk_worker_ready_once)) {
                if (xr_bndk_call_ensure_ready(ctx, false)) {
                    (void)xr_bndk_call_switch_mode(ctx, (int32_t)want_mode);
                    ctx->bndk_worker_ready_once = true;
                    ctx->bndk_worker_applied_mode = want_mode;
                    pthread_mutex_lock(&ctx->bndk_lock);
                    ctx->bndk_applied_mode = want_mode;
                    pthread_mutex_unlock(&ctx->bndk_lock);
                }
            }
            if (xr_audio_is_fk_incall(ctx) &&
                __atomic_load_n(&ctx->call_mode, __ATOMIC_ACQUIRE) != DIJUN_AUDIO_MODE_IN_CALL) {
                did_exit_aidl_call = true;
            }
        }

        uint64_t elapsed_ms = br_mono_ms() - t0;
        __atomic_fetch_add(&ctx->stat_bndk_executed, 1ull, __ATOMIC_RELAXED);
        xr_bndk_update_max_rpc_ms(ctx, elapsed_ms);

        if (need_fallback) {
            /* R3.5.7-H (R2 P1-1 + R2-2 P1-R2-1): Update AIDL ownership atomically under
             * bndk_lock. When superseded by a newer IN_CALL request, set bndk_incall_pending
             * BEFORE clearing aidl_incall_active so is_aidl_incall_owned() NEVER drops across
             * the retry window (preventing a concurrent NORMAL hangup from missing the queue
             * and leaving a zombie IN_CALL state). */
            pthread_mutex_lock(&ctx->bndk_lock);
            bool superseded = (!ctx->bndk_stop && ctx->bndk_dirty_flags != 0u &&
                               ctx->bndk_desired_mode == DIJUN_AUDIO_MODE_IN_CALL);
            if (superseded) {
                __atomic_store_n(&ctx->bndk_incall_pending, true, __ATOMIC_RELEASE);
                __atomic_store_n(&ctx->aidl_incall_active, false, __ATOMIC_RELEASE);
            } else {
                __atomic_store_n(&ctx->aidl_incall_active, false, __ATOMIC_RELEASE);
                __atomic_store_n(&ctx->bndk_incall_pending, false, __ATOMIC_RELEASE);
            }
            pthread_mutex_unlock(&ctx->bndk_lock);
            if (!superseded && !__atomic_load_n(&ctx->bndk_stopping, __ATOMIC_ACQUIRE)) {
                /* Acquire stream_lock -> bndk_lock (strict global lock order) and re-check
                 * desired_gen == snap_gen so a concurrent new call in the unlock gap cannot
                 * race with ALSA dev=6 activation. */
                pthread_mutex_lock(&ctx->stream_lock);
                pthread_mutex_lock(&ctx->bndk_lock);
                bool still_latest = (!ctx->bndk_stop &&
                                     ctx->bndk_dirty_flags == 0u &&
                                     ctx->bndk_desired_gen == snap_gen);
                pthread_mutex_unlock(&ctx->bndk_lock);
                if (still_latest &&
                    !__atomic_load_n(&ctx->bndk_stopping, __ATOMIC_ACQUIRE) &&
                    __atomic_load_n(&ctx->call_mode, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_MODE_IN_CALL &&
                    !xr_audio_is_aidl_incall_owned(ctx)) {
                    xr_activate_alsa_incall_fallback(ctx);
                    xr_audio_write_runtime_state(ctx);
                }
                pthread_mutex_unlock(&ctx->stream_lock);
            }
        } else if (did_exit_aidl_call) {
            if (!__atomic_load_n(&ctx->bndk_stopping, __ATOMIC_ACQUIRE)) {
                pthread_mutex_lock(&ctx->stream_lock);
                if (!__atomic_load_n(&ctx->bndk_stopping, __ATOMIC_ACQUIRE) &&
                    __atomic_load_n(&ctx->call_mode, __ATOMIC_ACQUIRE) != DIJUN_AUDIO_MODE_IN_CALL &&
                    !xr_audio_is_aidl_incall_owned(ctx)) {
                    if (__atomic_load_n(&ctx->alsa_fallback_active, __ATOMIC_ACQUIRE)) {
                        xr_cleanup_alsa_incall_fallback_locked(ctx);
                    }
                    __atomic_store_n(&ctx->fk_incall_active, false, __ATOMIC_RELEASE);
                    xr_audio_restore_media_routes_after_call_locked(ctx);
                    xr_audio_write_runtime_state(ctx);
                }
                pthread_mutex_unlock(&ctx->stream_lock);
            }
        }

        pthread_mutex_lock(&ctx->bndk_lock);
        ctx->bndk_applied_gen = snap_gen;
        if (ctx->bndk_dirty_flags == 0u && ctx->bndk_desired_gen == snap_gen) {
            ctx->bndk_busy = false;
            pthread_cond_broadcast(&ctx->bndk_idle_cv);
        }
        pthread_mutex_unlock(&ctx->bndk_lock);
    }
    return NULL;
}

static bool xr_bndk_enqueue_locked(struct xr_audio_ctx *ctx, uint32_t dirty,
                                   uint32_t mode, uint32_t route_id,
                                   uint32_t voice_vol_q20, bool mic_muted) {
    if (!ctx || dirty == 0u) return false;
    pthread_mutex_lock(&ctx->bndk_lock);
    if (ctx->bndk_stop) {
        pthread_mutex_unlock(&ctx->bndk_lock);
        return false;
    }
    if (!ctx->bndk_worker_started) {
        if (pthread_create(&ctx->bndk_tid, NULL, xr_bndk_worker_main, ctx) != 0) {
            pthread_mutex_unlock(&ctx->bndk_lock);
            return false;
        }
        ctx->bndk_worker_started = true;
    }
    if ((dirty & XR_BNDK_DIRTY_MODE) != 0u)  ctx->bndk_desired_mode = mode;
    if ((dirty & XR_BNDK_DIRTY_ROUTE) != 0u) ctx->bndk_desired_route = route_id;
    if ((dirty & XR_BNDK_DIRTY_VOL) != 0u)   ctx->bndk_desired_voice_vol_q20 = voice_vol_q20;
    if ((dirty & XR_BNDK_DIRTY_MUTE) != 0u)  ctx->bndk_desired_mic_muted = mic_muted;
    ctx->bndk_dirty_flags |= dirty;
    ctx->bndk_desired_gen++;
    __atomic_fetch_add(&ctx->stat_bndk_enqueued, 1ull, __ATOMIC_RELAXED);
    pthread_cond_signal(&ctx->bndk_cv);
    pthread_mutex_unlock(&ctx->bndk_lock);
    return true;
}

static void xr_bndk_stop_and_join(struct xr_audio_ctx *ctx) {
    if (!ctx) return;
    __atomic_store_n(&ctx->bndk_stopping, true, __ATOMIC_RELEASE);
    pthread_mutex_lock(&ctx->bndk_lock);
    bool started = ctx->bndk_worker_started;
    ctx->bndk_stop = true;
    pthread_cond_broadcast(&ctx->bndk_cv);
    pthread_cond_broadcast(&ctx->bndk_idle_cv);
    pthread_mutex_unlock(&ctx->bndk_lock);
    if (started) {
        (void)pthread_join(ctx->bndk_tid, NULL);
        pthread_mutex_lock(&ctx->bndk_lock);
        ctx->bndk_worker_started = false;
        pthread_mutex_unlock(&ctx->bndk_lock);
    }
}

void xr_audio_set_bndk_ops(struct xr_audio_ctx *ctx, const struct xr_bndk_ops *ops) {
    if (!ctx || !ctx->initialized) return;
    pthread_mutex_lock(&ctx->stream_lock);
    pthread_mutex_lock(&ctx->bndk_lock);
    __atomic_store_n(&ctx->bndk_ops, ops, __ATOMIC_RELEASE);
    __atomic_store_n(&ctx->bndk_lib_missing, false, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&ctx->bndk_lock);
    pthread_mutex_unlock(&ctx->stream_lock);
}

int xr_audio_wait_bndk_idle(struct xr_audio_ctx *ctx, uint32_t timeout_ms) {
    if (!ctx || !ctx->initialized) return -EINVAL;
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    uint64_t add_ns = (uint64_t)timeout_ms * 1000000ull;
    ts.tv_sec += (time_t)(add_ns / 1000000000ull);
    ts.tv_nsec += (long)(add_ns % 1000000000ull);
    if (ts.tv_nsec >= 1000000000l) {
        ts.tv_sec += 1;
        ts.tv_nsec -= 1000000000l;
    }
    pthread_mutex_lock(&ctx->bndk_lock);
    int rc = 0;
    while (!ctx->bndk_stop && (ctx->bndk_busy || ctx->bndk_dirty_flags != 0u ||
                               ctx->bndk_applied_gen != ctx->bndk_desired_gen)) {
        int wrc = pthread_cond_timedwait(&ctx->bndk_idle_cv, &ctx->bndk_lock, &ts);
        if (wrc == ETIMEDOUT) {
            rc = -ETIMEDOUT;
            break;
        }
    }
    pthread_mutex_unlock(&ctx->bndk_lock);
    return rc;
}

static int xr_audio_set_route_locked(struct xr_audio_ctx *ctx, uint32_t route_id) {
    if (!ctx || !ctx->initialized) return -EINVAL;
    bool in_call = (__atomic_load_n(&ctx->call_mode, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_MODE_IN_CALL);
    if (route_id >= 1u && route_id <= DIJUN_AUDIO_ROUTE_DP_AUX) {
        if (in_call && route_id == DIJUN_AUDIO_ROUTE_DP_AUX) {
            bridge_diag_logf("set_route reject dp_aux during active IN_CALL");
            return -EBUSY;
        }
        uint32_t prev_out_route = __atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE);
        __atomic_store_n(&ctx->active_out_route, route_id, __ATOMIC_RELEASE);
        if (prev_out_route != route_id &&
            (prev_out_route == DIJUN_AUDIO_ROUTE_SPEAKER ||
             route_id == DIJUN_AUDIO_ROUTE_SPEAKER)) {
            xr_audio_reset_dsp_reprobe_state(ctx, true);
        }
        if (route_id == DIJUN_AUDIO_ROUTE_DP_AUX) {
            refresh_dp_audio_policy_if_changed(ctx, true);
        }
        struct xr_usb_dac_caps hot_usb_caps;
        memset(&hot_usb_caps, 0, sizeof(hot_usb_caps));
        hot_usb_caps.card_idx = -1;
        if (route_id == DIJUN_AUDIO_ROUTE_USB_HEADSET) {
            const char *dac_root = getenv("DIJUN_USB_DAC_SYSROOT");
            if (xr_usb_dac_probe_caps(dac_root, &hot_usb_caps) == 0) {
                pthread_mutex_lock(&ctx->profile_lock);
                ctx->usb_dac_caps = hot_usb_caps;
                pthread_mutex_unlock(&ctx->profile_lock);
            }
        }
        /* Ring 1 + R3.5.7-C (3b): Atomic live cross-card migration in xr_audio_set_route() with
         * strict pop-free ordering:
         * - Switching OFF USB -> close USB handles -> reset SpatialDap IIR -> apply target SPEAKER/voice
         *   XML route -> open card0 (40ms zero pre-roll + >=30ms fade-in).
         * - Switching ON USB  -> reset SpatialDap IIR -> migrate active streams to card1+ (30ms zero
         *   pre-roll + >=30ms fade-in).
         * - Sync non-migration route changes -> reset SpatialDap IIR + unified pre-roll & >=30ms fade-in
         *   (1b in-call non-USB card0 background toggle skips blocking pre-roll to avoid media FE stall). */
        pthread_mutex_lock(&ctx->profile_lock);
        bool was_armed = ctx->pre_route_mute_armed;
        ctx->pre_route_mute_armed = false;
        pthread_mutex_unlock(&ctx->profile_lock);
        for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
            if (ctx->streams[i].in_use && !ctx->streams[i].is_capture) {
                ctx->streams[i].bp_preroute_drain_pending = false;
            }
        }

        bool stream_migrated[XR_MAX_AUDIO_STREAMS];
        memset(stream_migrated, 0, sizeof(stream_migrated));
        bool migrated_any = false;
        bool spatial_dap_reset_done = false;
        const char *target_dev_path = out_route_to_dev_path(route_id);
        bool dev_already_active = (target_dev_path && ctx->active_dev_out[0] != '\0' &&
                                   strcmp(ctx->active_dev_out, target_dev_path) == 0);

        if (route_id == DIJUN_AUDIO_ROUTE_USB_HEADSET) {
            if (hot_usb_caps.connected && hot_usb_caps.card_idx >= 1) {
                for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
                    if (ctx->streams[i].in_use && !ctx->streams[i].is_capture &&
                        ctx->streams[i].usb_dac_card_idx < 1) {
                        if (xr_audio_migrate_render_stream_to_usb(ctx, &ctx->streams[i], &hot_usb_caps)) {
                            stream_migrated[i] = true;
                            migrated_any = true;
                            spatial_dap_reset_done = true;
                        }
                    }
                }
            }
            if ((prev_out_route != route_id || was_armed) && !spatial_dap_reset_done) {
                xr_audio_pop_guard_reset_spatial_dap_locked(ctx, 48000u);
                spatial_dap_reset_done = true;
            }
            if (in_call && xr_audio_is_aidl_incall_owned(ctx)) {
                if (!xr_bndk_enqueue_locked(ctx, XR_BNDK_DIRTY_ROUTE, DIJUN_AUDIO_MODE_IN_CALL,
                                            route_id, ctx->voice_vol_q20,
                                            __atomic_load_n(&ctx->mic_muted, __ATOMIC_ACQUIRE))) {
                    xr_activate_alsa_incall_fallback(ctx);
                }
            } else if (in_call) {
                apply_voice_xml_route_out(ctx, out_route_to_xml_path(route_id, false, true),
                                          out_route_to_voice_dev_path(route_id));
            } else if (prev_out_route != route_id || migrated_any || was_armed || !dev_already_active) {
                bool usb_mig_failed_with_spk = (hot_usb_caps.connected && hot_usb_caps.card_idx >= 1 &&
                                                !migrated_any &&
                                                !xr_has_other_usb_out_stream(ctx, NULL) &&
                                                xr_has_other_card0_speaker_stream(ctx, NULL));
                if (!usb_mig_failed_with_spk) {
                    apply_xml_route_out_all_active(ctx, route_id);
                } else {
                    bridge_diag_logf("set_route usb_mig_failed_keep_spk card=%d", hot_usb_caps.card_idx);
                }
            }
        } else {
            bool need_card0_mig[XR_MAX_AUDIO_STREAMS];
            memset(need_card0_mig, 0, sizeof(need_card0_mig));
            bool any_need_mig = false;
            bool any_mig_card0_capable = false;
            bool any_existing_card0 = false;
            for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
                struct xr_audio_stream *ps = &ctx->streams[i];
                if (!ps->in_use || ps->is_capture) continue;
                bool ps_dsd = xr_audio_stream_forbid_card0_fallback(ps);
                bool ps_usb = xr_stream_uses_usb_out(ps);
                bool ps_det = (!ps_usb && !ctx->mock_mode && !ps->tinyalsa_pcm && ps->usb_dac_fd < 0 && !ps_dsd);
                if (ps_usb || ps_det) {
                    need_card0_mig[i] = true;
                    any_need_mig = true;
                    if (!ps_dsd && ps->channels >= 1u && ps->channels <= 2u) {
                        any_mig_card0_capable = true;
                    }
                    if (ps_usb) {
                        xr_audio_close_usb_out_handles_locked(ctx, ps);
                    }
                } else {
                    any_existing_card0 = true;
                }
            }
            if (prev_out_route == DIJUN_AUDIO_ROUTE_USB_HEADSET || any_need_mig) {
                /* R2 P1-4: Refresh cached usb_dac_caps on leaving USB so audio_runtime.state
                 * never reports stale usb_dac_connected=1 after an idle or sync unplug. */
                const char *dac_root = getenv("DIJUN_USB_DAC_SYSROOT");
                struct xr_usb_dac_caps probe_c;
                memset(&probe_c, 0, sizeof(probe_c));
                probe_c.card_idx = -1;
                if (xr_usb_dac_probe_caps(dac_root, &probe_c) == 0 && probe_c.connected) {
                    pthread_mutex_lock(&ctx->profile_lock);
                    ctx->usb_dac_caps = probe_c;
                    pthread_mutex_unlock(&ctx->profile_lock);
                } else {
                    pthread_mutex_lock(&ctx->profile_lock);
                    ctx->usb_dac_caps.connected = false;
                    ctx->usb_dac_caps.card_idx = -1;
                    ctx->usb_dac_caps.card_name[0] = '\0';
                    pthread_mutex_unlock(&ctx->profile_lock);
                    ctx->usb_mixer_logged_card = -1;
                }
            }
            if (prev_out_route != route_id || any_need_mig || was_armed) {
                xr_audio_pop_guard_reset_spatial_dap_locked(ctx, 48000u);
                spatial_dap_reset_done = true;
            }
            if (in_call && xr_audio_is_aidl_incall_owned(ctx)) {
                if (!xr_bndk_enqueue_locked(ctx, XR_BNDK_DIRTY_ROUTE, DIJUN_AUDIO_MODE_IN_CALL,
                                            route_id, ctx->voice_vol_q20,
                                            __atomic_load_n(&ctx->mic_muted, __ATOMIC_ACQUIRE))) {
                    xr_activate_alsa_incall_fallback(ctx);
                }
            } else if (in_call) {
                apply_voice_xml_route_out(ctx, out_route_to_xml_path(route_id, false, true),
                                          out_route_to_voice_dev_path(route_id));
                uint32_t cur_in = __atomic_load_n(&ctx->active_in_route, __ATOMIC_ACQUIRE);
                if (route_id == DIJUN_AUDIO_ROUTE_SPEAKER &&
                    cur_in == DIJUN_AUDIO_ROUTE_BUILTIN_MIC) {
                    __atomic_store_n(&ctx->active_in_route, DIJUN_AUDIO_ROUTE_BACK_MIC, __ATOMIC_RELEASE);
                    apply_voice_xml_route_in(ctx, in_route_to_xml_path(DIJUN_AUDIO_ROUTE_BACK_MIC, true),
                                             in_route_to_dev_path(DIJUN_AUDIO_ROUTE_BACK_MIC));
                } else if (route_id == DIJUN_AUDIO_ROUTE_EARPIECE &&
                           cur_in == DIJUN_AUDIO_ROUTE_BACK_MIC) {
                    __atomic_store_n(&ctx->active_in_route, DIJUN_AUDIO_ROUTE_BUILTIN_MIC, __ATOMIC_RELEASE);
                    apply_voice_xml_route_in(ctx, in_route_to_xml_path(DIJUN_AUDIO_ROUTE_BUILTIN_MIC, true),
                                             in_route_to_dev_path(DIJUN_AUDIO_ROUTE_BUILTIN_MIC));
                }
            } else if ((!any_need_mig || any_mig_card0_capable || any_existing_card0) &&
                       (prev_out_route != route_id || any_need_mig || was_armed || !dev_already_active)) {
                if (route_id == DIJUN_AUDIO_ROUTE_SPEAKER &&
                    (prev_out_route != DIJUN_AUDIO_ROUTE_SPEAKER ||
                     (any_need_mig && !xr_has_active_speaker_pcm_stream_locked(ctx))) &&
                    xr_audio_has_card0_mixer(ctx)) {
                    ctx->spk_amp_soft_pending = true;
                    ctx->spk_amp_soft_armed_ms = br_mono_ms();
                } else if (route_id != DIJUN_AUDIO_ROUTE_SPEAKER) {
                    ctx->spk_amp_soft_pending = false;
                    ctx->spk_amp_soft_armed_ms = 0ull;
                }
                apply_xml_route_out_all_active_ex(ctx, route_id, !any_mig_card0_capable);
            }
            for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
                if (need_card0_mig[i]) {
                    if (xr_audio_migrate_render_stream_to_card0(ctx, &ctx->streams[i], route_id, spatial_dap_reset_done)) {
                        stream_migrated[i] = true;
                        migrated_any = true;
                    }
                }
            }
            if (migrated_any && route_id == DIJUN_AUDIO_ROUTE_SPEAKER) {
                xr_audio_reset_dsp_reprobe_state(ctx, true);
            }
            xr_audio_maybe_flush_spk_amp_soft_locked(ctx);
        }

        bool incall_card0_only_toggle = (in_call &&
                                         prev_out_route != DIJUN_AUDIO_ROUTE_USB_HEADSET &&
                                         route_id != DIJUN_AUDIO_ROUTE_USB_HEADSET);
        for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
            if (ctx->streams[i].in_use && !ctx->streams[i].is_capture) {
                if (ctx->streams[i].ring) {
                    __atomic_store_n(&ctx->streams[i].ring->route_id, route_id, __ATOMIC_RELEASE);
                }
                if ((prev_out_route != route_id || was_armed) && ctx->streams[i].render_inflight) {
                    xr_audio_render_bump_epoch_locked(&ctx->streams[i]);
                }
                if (!stream_migrated[i] && (prev_out_route != route_id || was_armed)) {
                    uint32_t preroll_ms = incall_card0_only_toggle
                                              ? 0u
                                              : xr_audio_pop_guard_preroll_ms_for_route(route_id);
                    xr_audio_arm_pop_guard_locked(ctx, &ctx->streams[i], preroll_ms,
                                                  route_id, !spatial_dap_reset_done);
                    spatial_dap_reset_done = true;
                }
            }
        }
        /* R4P10-W6 / S2: Leaving BT_A2DP or entering call clears dax3_spatial_bypass uniformly */
        {
            uint32_t cur_cmode = __atomic_load_n(&ctx->call_mode, __ATOMIC_ACQUIRE);
            bool allow_bt_spat = (route_id == DIJUN_AUDIO_ROUTE_BT_A2DP) &&
                                 (cur_cmode != DIJUN_AUDIO_MODE_IN_CALL) &&
                                 (cur_cmode != DIJUN_AUDIO_MODE_IN_COMMUNICATION);
            bool cleared = false;
            pthread_mutex_lock(&ctx->profile_lock);
            if (!allow_bt_spat &&
                (ctx->spatial_mutex.dax3_spatial_bypass != 0u || ctx->spatial_mutex.spatial_active != 0u)) {
                ctx->spatial_mutex.dax3_spatial_bypass = 0u;
                ctx->spatial_mutex.spatial_active = 0u;
                ctx->spatial_mutex.head_tracking_active = 0u;
                ctx->spatial_mutex.bt_codec_type = DIJUN_BT_CODEC_UNKNOWN;
                ctx->spatial_mutex.owner_pid = 0u;
                ctx->spatial_mutex_owner_token = 0ull;
                ctx->spatial_mutex_epoch++;
                ctx->spatial_mutex.mutex_transitions++;
                cleared = true;
            }
            ctx->spatial_mutex.active_out_route = route_id;
            pthread_mutex_unlock(&ctx->profile_lock);
            if (cleared) {
                (void)xr_spatial_dap_set_spatial_bypass(&ctx->spatial_dap, false);
            }
        }
        xr_audio_write_runtime_state(ctx);
        return 0;
    }
    if (route_id >= DIJUN_AUDIO_ROUTE_BUILTIN_MIC && route_id <= DIJUN_AUDIO_ROUTE_BT_SCO_MIC) {
        if (__atomic_load_n(&ctx->active_in_route, __ATOMIC_ACQUIRE) == route_id &&
            ctx->active_path_in[0] != '\0' && !in_call) {
            /* Idempotent fast return: prevents CAMCORDER (src=128) zoom/extra-param storms
             * from repeatedly resetting/re-applying ALSA capture mixer paths mid-recording. */
            for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
                if (ctx->streams[i].in_use && ctx->streams[i].is_capture && ctx->streams[i].ring)
                    __atomic_store_n(&ctx->streams[i].ring->route_id, route_id, __ATOMIC_RELEASE);
            }
            return 0;
        }
        __atomic_store_n(&ctx->active_in_route, route_id, __ATOMIC_RELEASE);
        if (in_call && xr_audio_is_aidl_incall_owned(ctx)) {
            /* audio.service-aidl ResourceManager owns voice mic pairing during AIDL IN_CALL */
        } else if (in_call) {
            apply_voice_xml_route_in(ctx, in_route_to_xml_path(route_id, true),
                                     in_route_to_dev_path(route_id));
        } else {
            uint32_t cap_dev = xr_audio_active_cap_dev(ctx);
            apply_xml_route_in_for_dev(ctx, cap_dev,
                                       in_route_to_xml_path_for_dev(route_id, cap_dev, false),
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

static bool xr_audio_has_render_inflight_locked(const struct xr_audio_ctx *ctx) {
    if (!ctx) return false;
    for (size_t i = 0u; i < XR_MAX_AUDIO_STREAMS; i++) {
        if (ctx->streams[i].in_use && !ctx->streams[i].is_capture && ctx->streams[i].render_inflight) {
            return true;
        }
    }
    return false;
}

static void xr_audio_make_mono_deadline(uint32_t timeout_ms, struct timespec *ts) {
    clock_gettime(CLOCK_MONOTONIC, ts);
    uint64_t add_ns = (uint64_t)timeout_ms * 1000000ull;
    ts->tv_sec += (time_t)(add_ns / 1000000000ull);
    ts->tv_nsec += (long)(add_ns % 1000000000ull);
    if (ts->tv_nsec >= 1000000000l) {
        ts->tv_sec += 1;
        ts->tv_nsec -= 1000000000l;
    }
}

bool xr_audio_has_render_inflight(struct xr_audio_ctx *ctx) {
    if (!ctx || !ctx->initialized) return false;
    pthread_mutex_lock(&ctx->stream_lock);
    bool res = xr_audio_has_render_inflight_locked(ctx);
    pthread_mutex_unlock(&ctx->stream_lock);
    return res;
}

void xr_audio_preempt_render_for_route(struct xr_audio_ctx *ctx) {
    if (!ctx || !ctx->initialized) return;
    pthread_mutex_lock(&ctx->stream_lock);
    for (size_t i = 0u; i < XR_MAX_AUDIO_STREAMS; i++) {
        if (ctx->streams[i].in_use && !ctx->streams[i].is_capture && ctx->streams[i].render_inflight) {
            xr_audio_render_bump_epoch_locked(&ctx->streams[i]);
        }
    }
    pthread_mutex_unlock(&ctx->stream_lock);
}

void xr_audio_interrupt_render_io(struct xr_audio_ctx *ctx) {
    if (!ctx || !ctx->initialized) return;
    __atomic_store_n(&ctx->render_io_abort_all, true, __ATOMIC_RELEASE);
    __atomic_fetch_add(&ctx->route_switch_waiters, 1u, __ATOMIC_ACQ_REL);
    pthread_mutex_lock(&ctx->stream_lock);
    for (size_t i = 0u; i < XR_MAX_AUDIO_STREAMS; i++) {
        struct xr_audio_stream *s = &ctx->streams[i];
        if (!s->in_use || s->is_capture || !s->render_inflight) continue;
        xr_audio_render_bump_epoch_locked(s);
        __atomic_store_n(&s->render_io_abort, true, __ATOMIC_RELEASE);
        if (s->render_io_pcm && ctx->fn_pcm_stop) {
            void *p = s->render_io_pcm;
            int (*fn_stop)(void *) = ctx->fn_pcm_stop;
            s->render_io_pin_cnt++;
            pthread_mutex_unlock(&ctx->stream_lock);
            (void)fn_stop(p);
            pthread_mutex_lock(&ctx->stream_lock);
            s->render_io_pin_cnt--;
            pthread_cond_broadcast(&ctx->render_inflight_cv);
        }
        if (s->render_io_usb_fd >= 0) {
            int ufd = s->render_io_usb_fd;
            s->render_io_pin_cnt++;
            pthread_mutex_unlock(&ctx->stream_lock);
            (void)xr_audio_usb_ioctl(ctx, ufd, XR_SNDRV_PCM_IOCTL_DROP, NULL);
            pthread_mutex_lock(&ctx->stream_lock);
            s->render_io_pin_cnt--;
            pthread_cond_broadcast(&ctx->render_inflight_cv);
        }
    }
    pthread_mutex_unlock(&ctx->stream_lock);
    __atomic_fetch_sub(&ctx->route_switch_waiters, 1u, __ATOMIC_RELEASE);
}

int xr_audio_set_route_ex(struct xr_audio_ctx *ctx, uint32_t route_id, uint32_t wait_inflight_ms) {
    if (!ctx || !ctx->initialized) return -EINVAL;
    __atomic_fetch_add(&ctx->route_switch_waiters, 1u, __ATOMIC_ACQ_REL);
    pthread_mutex_lock(&ctx->stream_lock);
    if (wait_inflight_ms > 0u && ctx->initialized &&
        route_id >= 1u && route_id <= DIJUN_AUDIO_ROUTE_DP_AUX &&
        xr_audio_has_render_inflight_locked(ctx)) {
        uint32_t cur_out = __atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE);
        if (cur_out != route_id) {
            for (size_t i = 0u; i < XR_MAX_AUDIO_STREAMS; i++) {
                if (ctx->streams[i].in_use && !ctx->streams[i].is_capture &&
                    ctx->streams[i].render_inflight) {
                    xr_audio_render_bump_epoch_locked(&ctx->streams[i]);
                }
            }
            struct timespec dl;
            xr_audio_make_mono_deadline(wait_inflight_ms, &dl);
            while (ctx->initialized && xr_audio_has_render_inflight_locked(ctx)) {
                int wrc = pthread_cond_timedwait(&ctx->render_inflight_cv, &ctx->stream_lock, &dl);
                if (wrc == ETIMEDOUT || (wrc != 0 && wrc != EINTR)) break;
            }
        }
    }
    __atomic_fetch_sub(&ctx->route_switch_waiters, 1u, __ATOMIC_RELEASE);
    int rc = ctx->initialized ? xr_audio_set_route_locked(ctx, route_id) : -EINVAL;
    pthread_mutex_unlock(&ctx->stream_lock);
    if (rc == 0) {
        xr_audio_bt_spat_notify_route_or_mode(ctx);
    }
    return rc;
}

int xr_audio_set_route(struct xr_audio_ctx *ctx, uint32_t route_id) {
    return xr_audio_set_route_ex(ctx, route_id, XR_AUDIO_SET_ROUTE_WAIT_MS);
}

static int xr_audio_set_call_mode_with_route_locked(struct xr_audio_ctx *ctx,
                                                    uint32_t call_mode,
                                                    uint32_t route_id) {
    if (!ctx || !ctx->initialized) return -EINVAL;
    if (call_mode > DIJUN_AUDIO_MODE_IN_COMMUNICATION) return -EINVAL;

    uint32_t prev = __atomic_load_n(&ctx->call_mode, __ATOMIC_ACQUIRE);
    uint32_t cur_out_rt = __atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE);
    bool route_changed_by_call_mode = false;
    /* R3.5.7-H: Honor caller-supplied non-USB/non-DP route_id atomically when entering IN_CALL
     * so bndk_worker builds the very first telephony patch directly to the target route
     * (e.g. EARPIECE) instead of building a throwaway SPEAKER patch first. */
    if (call_mode == DIJUN_AUDIO_MODE_IN_CALL &&
        route_id >= DIJUN_AUDIO_ROUTE_SPEAKER &&
        route_id < DIJUN_AUDIO_ROUTE_DP_AUX &&
        route_id != DIJUN_AUDIO_ROUTE_USB_HEADSET &&
        cur_out_rt != DIJUN_AUDIO_ROUTE_USB_HEADSET &&
        cur_out_rt != route_id) {
        __atomic_store_n(&ctx->active_out_route, route_id, __ATOMIC_RELEASE);
        cur_out_rt = route_id;
        route_changed_by_call_mode = true;
        for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
            if (ctx->streams[i].in_use && !ctx->streams[i].is_capture && ctx->streams[i].ring) {
                __atomic_store_n(&ctx->streams[i].ring->route_id, route_id, __ATOMIC_RELEASE);
            }
        }
    }

    __atomic_store_n(&ctx->call_mode, call_mode, __ATOMIC_RELEASE);
    if (prev != call_mode) {
        ctx->in_ctl_synced = false;
        ctx->in_ctl_force_resync = true;
        for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
            if (ctx->streams[i].in_use && !ctx->streams[i].is_capture) {
                uint32_t dsp_sr = ctx->streams[i].hw_sample_rate
                                      ? ctx->streams[i].hw_sample_rate
                                      : ctx->streams[i].sample_rate;
                struct dijun_mute_ramp_state saved_mr = ctx->streams[i].spk_dsp.mute_ramp;
                ctx->streams[i].limiter_env_gain = 1.0f;
                dijun_spk_dsp_reset(&ctx->streams[i].spk_dsp,
                                    dsp_sr,
                                    ctx->streams[i].channels);
                /* R2 P1-5: Preserve any active pop-guard fade-in armed by an immediately
                 * preceding SET_ROUTE (e.g., render_select_scene -> SET_ROUTE + SET_CALL_MODE). */
                ctx->streams[i].spk_dsp.mute_ramp = saved_mr;
                if ((saved_mr.rem_frames > 0u || saved_mr.gain < 0.9999f) &&
                    !ctx->streams[i].bit_perfect_active &&
                    !ctx->streams[i].dp_bit_exact_active) {
                    uint32_t cur_rt = __atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE);
                    if (cur_rt == DIJUN_AUDIO_ROUTE_SPEAKER || cur_rt == DIJUN_AUDIO_ROUTE_DP_AUX) {
                        ctx->streams[i].pop_guard_ramp_hold_frames = ctx->streams[i].spk_dsp.la_len;
                    }
                }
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

    if (route_changed_by_call_mode) {
        /* R3.5.7-H (R2 P1-2): Keep R3.5.7-C pop-guard contract intact whenever SET_CALL_MODE
         * changes active_out_route directly (reset SpatialDap IIR + 0ms preroll + >=30ms fade-in). */
        xr_audio_pop_guard_reset_spatial_dap_locked(ctx, 48000u);
        for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
            if (ctx->streams[i].in_use && !ctx->streams[i].is_capture &&
                !xr_stream_uses_usb_out(&ctx->streams[i])) {
                if (ctx->streams[i].render_inflight) {
                    xr_audio_render_bump_epoch_locked(&ctx->streams[i]);
                }
                xr_audio_arm_pop_guard_locked(ctx, &ctx->streams[i], 0u, cur_out_rt, false);
            }
        }
    }

    /* R4P10-S2 (W6 P1-04): Unify spatial mutex cleanup across call-mode & active_out_route transitions */
    {
        bool allow_bt_spat = (cur_out_rt == DIJUN_AUDIO_ROUTE_BT_A2DP) &&
                             (call_mode != DIJUN_AUDIO_MODE_IN_CALL) &&
                             (call_mode != DIJUN_AUDIO_MODE_IN_COMMUNICATION);
        bool cleared = false;
        pthread_mutex_lock(&ctx->profile_lock);
        if (!allow_bt_spat &&
            (ctx->spatial_mutex.dax3_spatial_bypass != 0u || ctx->spatial_mutex.spatial_active != 0u)) {
            ctx->spatial_mutex.dax3_spatial_bypass = 0u;
            ctx->spatial_mutex.spatial_active = 0u;
            ctx->spatial_mutex.head_tracking_active = 0u;
            ctx->spatial_mutex.bt_codec_type = DIJUN_BT_CODEC_UNKNOWN;
            ctx->spatial_mutex.owner_pid = 0u;
            ctx->spatial_mutex_owner_token = 0ull;
            ctx->spatial_mutex_epoch++;
            ctx->spatial_mutex.mutex_transitions++;
            cleared = true;
        }
        ctx->spatial_mutex.active_out_route = cur_out_rt;
        pthread_mutex_unlock(&ctx->profile_lock);
        if (cleared) {
            (void)xr_spatial_dap_set_spatial_bypass(&ctx->spatial_dap, false);
        }
    }

    if (call_mode == DIJUN_AUDIO_MODE_IN_CALL && prev != DIJUN_AUDIO_MODE_IN_CALL) {
        bool queued = false;
        if (xr_audio_bndk_should_use_async(ctx)) {
            if (!has_stream_dir(ctx, false, true)) reset_xml_route_out(ctx);
            if (!has_stream_dir(ctx, true, true))  reset_xml_route_in(ctx);
            __atomic_store_n(&ctx->bndk_incall_pending, true, __ATOMIC_RELEASE);
            __atomic_store_n(&ctx->fk_incall_active, true, __ATOMIC_RELEASE);
            queued = xr_bndk_enqueue_locked(
                ctx,
                XR_BNDK_DIRTY_MODE | XR_BNDK_DIRTY_ROUTE | XR_BNDK_DIRTY_VOL | XR_BNDK_DIRTY_MUTE,
                DIJUN_AUDIO_MODE_IN_CALL,
                cur_out_rt,
                ctx->voice_vol_q20,
                __atomic_load_n(&ctx->mic_muted, __ATOMIC_ACQUIRE));
            if (!queued) {
                __atomic_store_n(&ctx->bndk_incall_pending, false, __ATOMIC_RELEASE);
            }
        }
        if (!queued) {
            xr_activate_alsa_incall_fallback(ctx);
        }
    } else if (call_mode == DIJUN_AUDIO_MODE_IN_CALL && prev == DIJUN_AUDIO_MODE_IN_CALL) {
        if (route_id >= DIJUN_AUDIO_ROUTE_SPEAKER && route_id < DIJUN_AUDIO_ROUTE_DP_AUX &&
            xr_audio_is_aidl_incall_owned(ctx)) {
            (void)xr_bndk_enqueue_locked(ctx, XR_BNDK_DIRTY_ROUTE, DIJUN_AUDIO_MODE_IN_CALL,
                                         cur_out_rt, ctx->voice_vol_q20,
                                         __atomic_load_n(&ctx->mic_muted, __ATOMIC_ACQUIRE));
        } else if (route_changed_by_call_mode) {
            /* R3.5.7-H (R2 P1-2): Apply voice XML route immediately in ALSA dev=6 fallback mode */
            apply_voice_xml_route_out(ctx, out_route_to_xml_path(cur_out_rt, false, true),
                                      out_route_to_voice_dev_path(cur_out_rt));
            uint32_t cur_in = __atomic_load_n(&ctx->active_in_route, __ATOMIC_ACQUIRE);
            if (cur_out_rt == DIJUN_AUDIO_ROUTE_SPEAKER &&
                cur_in == DIJUN_AUDIO_ROUTE_BUILTIN_MIC) {
                __atomic_store_n(&ctx->active_in_route, DIJUN_AUDIO_ROUTE_BACK_MIC, __ATOMIC_RELEASE);
                apply_voice_xml_route_in(ctx, in_route_to_xml_path(DIJUN_AUDIO_ROUTE_BACK_MIC, true),
                                         in_route_to_dev_path(DIJUN_AUDIO_ROUTE_BACK_MIC));
            } else if (cur_out_rt == DIJUN_AUDIO_ROUTE_EARPIECE &&
                       cur_in == DIJUN_AUDIO_ROUTE_BACK_MIC) {
                __atomic_store_n(&ctx->active_in_route, DIJUN_AUDIO_ROUTE_BUILTIN_MIC, __ATOMIC_RELEASE);
                apply_voice_xml_route_in(ctx, in_route_to_xml_path(DIJUN_AUDIO_ROUTE_BUILTIN_MIC, true),
                                         in_route_to_dev_path(DIJUN_AUDIO_ROUTE_BUILTIN_MIC));
            }
        }
    } else if (call_mode != DIJUN_AUDIO_MODE_IN_CALL && prev == DIJUN_AUDIO_MODE_IN_CALL) {
        if (xr_audio_is_aidl_incall_owned(ctx)) {
            if (__atomic_load_n(&ctx->alsa_fallback_active, __ATOMIC_ACQUIRE)) {
                xr_cleanup_alsa_incall_fallback_locked(ctx);
            }
            __atomic_store_n(&ctx->bndk_incall_pending, false, __ATOMIC_RELEASE);
            if (!xr_bndk_enqueue_locked(ctx, XR_BNDK_DIRTY_MODE, call_mode, cur_out_rt,
                                        ctx->voice_vol_q20,
                                        __atomic_load_n(&ctx->mic_muted, __ATOMIC_ACQUIRE))) {
                __atomic_store_n(&ctx->aidl_incall_active, false, __ATOMIC_RELEASE);
                __atomic_store_n(&ctx->fk_incall_active, false, __ATOMIC_RELEASE);
                xr_audio_restore_media_routes_after_call_locked(ctx);
            }
        } else {
            xr_cleanup_alsa_incall_fallback_locked(ctx);
            __atomic_store_n(&ctx->fk_incall_active, false, __ATOMIC_RELEASE);
            xr_audio_restore_media_routes_after_call_locked(ctx);
        }
    } else if (prev != call_mode && xr_audio_bndk_should_use_async(ctx)) {
        (void)xr_bndk_enqueue_locked(ctx, XR_BNDK_DIRTY_MODE, call_mode, cur_out_rt,
                                     ctx->voice_vol_q20,
                                     __atomic_load_n(&ctx->mic_muted, __ATOMIC_ACQUIRE));
    }

    /* SENS-BUG-02: Always flush call_mode (0/1/2/3) & routes to audio_runtime.state in real time */
    xr_audio_write_runtime_state(ctx);
    return 0;
}

int xr_audio_set_call_mode_with_route(struct xr_audio_ctx *ctx, uint32_t call_mode, uint32_t route_id) {
    if (!ctx || !ctx->initialized) return -EINVAL;
    __atomic_fetch_add(&ctx->route_switch_waiters, 1u, __ATOMIC_ACQ_REL);
    pthread_mutex_lock(&ctx->stream_lock);
    __atomic_fetch_sub(&ctx->route_switch_waiters, 1u, __ATOMIC_RELEASE);
    int rc = xr_audio_set_call_mode_with_route_locked(ctx, call_mode, route_id);
    pthread_mutex_unlock(&ctx->stream_lock);
    if (rc == 0) {
        xr_audio_bt_spat_notify_route_or_mode(ctx);
    }
    return rc;
}

int xr_audio_set_call_mode(struct xr_audio_ctx *ctx, uint32_t call_mode) {
    return xr_audio_set_call_mode_with_route(ctx, call_mode, 0u);
}

/* ---------------- Post-W48 Audio Profile, Anti-Pop Mute & USB DAC APIs ---------------- */

int xr_audio_set_profile(struct xr_audio_ctx *ctx, const struct dijun_audio_profile_cfg *cfg) {
    if (!ctx || !ctx->initialized || !cfg) return -EINVAL;
    if (cfg->sound_mode > DIJUN_SOUND_MODE_SPATIAL_DAP) return -EINVAL;
    if (cfg->spatial_dap_dax3_profile >= DIJUN_R4P10_DAX3_UI_COUNT) return -EINVAL;
    if (cfg->rotation_deg != 0u && cfg->rotation_deg != 90u &&
        cfg->rotation_deg != 180u && cfg->rotation_deg != 270u) {
        return -EINVAL;
    }
    if (cfg->headset_mute_ramp_ms > 100u) return -EINVAL;

    pthread_mutex_lock(&ctx->stream_lock);
    pthread_mutex_lock(&ctx->profile_lock);
    ctx->profile.speaker_full_power   = cfg->speaker_full_power ? 1u : 0u;
    ctx->profile.outdoor_boost_200    = cfg->outdoor_boost_200 ? 1u : 0u;
    ctx->profile.sound_mode           = cfg->sound_mode;
    if (cfg->sound_mode == DIJUN_SOUND_MODE_ORIGINAL) {
        ctx->profile.spatial_dap_dax3_profile = DIJUN_R4P10_DAX3_UI_OFF;
    } else if (cfg->spatial_dap_dax3_profile != DIJUN_R4P10_DAX3_UI_OFF) {
        ctx->profile.spatial_dap_dax3_profile = cfg->spatial_dap_dax3_profile;
    } else if (ctx->profile.spatial_dap_dax3_profile == DIJUN_R4P10_DAX3_UI_OFF) {
        ctx->profile.spatial_dap_dax3_profile = DIJUN_R4P10_DAX3_UI_DYNAMIC;
    }
    ctx->profile.auto_rotate_lr       = cfg->auto_rotate_lr ? 1u : 0u;
    ctx->profile.rotation_deg         = cfg->rotation_deg;
    ctx->profile.usb_dac_bit_perfect  = cfg->usb_dac_bit_perfect ? 1u : 0u;
    ctx->profile.usb_dac_dop_dsd      = cfg->usb_dac_dop_dsd ? 1u : 0u;
    ctx->profile.headset_mute_ramp_ms = cfg->headset_mute_ramp_ms ? cfg->headset_mute_ramp_ms : 15u;
    struct dijun_audio_profile_cfg snap = ctx->profile;
    xr_audio_compute_speaker_hw_gains_locked(ctx);
    pthread_mutex_unlock(&ctx->profile_lock);

    if (snap.sound_mode == DIJUN_SOUND_MODE_SPATIAL_DAP) {
        int32_t dsp_prof = dijun_r4p10_dax3_ui_to_dsp(snap.spatial_dap_dax3_profile);
        if (dsp_prof >= 0) {
            (void)xr_spatial_dap_set_profile(&ctx->spatial_dap, (uint32_t)dsp_prof);
        }
    }
    (void)xr_spatial_dap_set_mode(&ctx->spatial_dap, snap.sound_mode);
    if (__atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_SPEAKER) {
        sync_alsa_out_controls(ctx, DIJUN_AUDIO_ROUTE_SPEAKER);
    }
    xr_audio_write_runtime_state(ctx);
    pthread_mutex_unlock(&ctx->stream_lock);
    bridge_diag_logf("set_profile full_pwr=%u outdoor200=%u sound_mode=%u dax3_prof=%u rot=%u auto_lr=%u usb_bp=%u",
                     snap.speaker_full_power, snap.outdoor_boost_200,
                     snap.sound_mode, snap.spatial_dap_dax3_profile,
                     snap.rotation_deg, snap.auto_rotate_lr, snap.usb_dac_bit_perfect);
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

    struct xr_spatial_dap_stats dst;
    xr_spatial_dap_get_stats(&ctx->spatial_dap, &dst);
    out->spatial_dap_engine_state = xr_spatial_dap_get_engine_state(&ctx->spatial_dap);
    out->spatial_dap_dax3_profile = (dst.sound_mode == DIJUN_SOUND_MODE_SPATIAL_DAP)
                                  ? dijun_r4p10_dax3_dsp_to_ui((int32_t)dst.profile_id)
                                  : (uint32_t)DIJUN_R4P10_DAX3_UI_OFF;
    out->lr_swapped_active  = (out->auto_rotate_lr != 0u && out->rotation_deg == 270u) ? 1u : 0u;
}

bool xr_audio_has_bp_preroute_drain(struct xr_audio_ctx *ctx) {
    if (!ctx || !ctx->initialized) return false;
    bool found = false;
    pthread_mutex_lock(&ctx->stream_lock);
    for (size_t i = 0u; i < XR_MAX_AUDIO_STREAMS; i++) {
        const struct xr_audio_stream *s = &ctx->streams[i];
        if (s->in_use && !s->is_capture && s->bit_perfect_active &&
            s->bp_preroute_drain_pending && !xr_audio_is_dsd_stream(s) &&
            __atomic_load_n(&s->running, __ATOMIC_ACQUIRE) && !s->paused) {
            found = true;
            break;
        }
    }
    pthread_mutex_unlock(&ctx->stream_lock);
    return found;
}

void xr_audio_drain_bp_preroute_silence(struct xr_audio_ctx *ctx) {
    if (!ctx || !ctx->initialized) return;
    pthread_mutex_lock(&ctx->stream_lock);
    for (size_t i = 0u; i < XR_MAX_AUDIO_STREAMS; i++) {
        struct xr_audio_stream *s = &ctx->streams[i];
        if (!s->in_use || s->is_capture || !s->bit_perfect_active ||
            !s->bp_preroute_drain_pending || xr_audio_is_dsd_stream(s) ||
            !__atomic_load_n(&s->running, __ATOMIC_ACQUIRE) || s->paused ||
            s->render_inflight) {
            continue;
        }
        s->bp_preroute_drain_pending = false;
        if (!ctx->mock_mode && (s->usb_dac_fd >= 0 || s->tinyalsa_pcm != NULL)) {
            uint32_t ep = s->render_epoch;
            s->render_inflight = true;
            s->render_io_pcm = NULL;
            s->render_io_pcm_close_pending = false;
            s->render_io_usb_fd = -1;
            s->render_io_is_card0 = false;
            s->render_io_card0_dev = 0u;
            __atomic_store_n(&s->render_io_abort, false, __ATOMIC_RELEASE);
            __atomic_store_n(&s->render_io_usb_fd_close_pending, false, __ATOMIC_RELEASE);
            xr_audio_write_bp_zero_period_locked(ctx, s, ep);
            while (s->render_io_pin_cnt > 0u) {
                pthread_cond_wait(&ctx->render_inflight_cv, &ctx->stream_lock);
            }
            s->render_io_is_card0 = false;
            s->render_io_card0_dev = 0u;
            s->render_inflight = false;
            pthread_cond_broadcast(&ctx->render_inflight_cv);
        }
        if (s->in_use && s->bit_perfect_active && s->spk_dsp.mute_ramp.target < 0.001f) {
            pthread_mutex_lock(&ctx->profile_lock);
            bool still_armed = ctx->pre_route_mute_armed;
            pthread_mutex_unlock(&ctx->profile_lock);
            if (still_armed) {
                s->spk_dsp.mute_ramp.gain = 0.0f;
                s->spk_dsp.mute_ramp.rem_frames = 0u;
            }
        }
    }
    pthread_mutex_unlock(&ctx->stream_lock);
}

/* R8-r6 P1-06: Strictly non-blocking. Arms mute ramps and marks active bit-perfect streams
 * for unlocked 1-period zero drain; returns remaining fade duration in *out_drain_ms so the
 * bridge schedules completion via timerfd + render_worker without stalling the epoll thread. */
int xr_audio_pre_route_mute_ex(struct xr_audio_ctx *ctx,
                               const struct dijun_audio_preroute_mute_req *req,
                               uint32_t *out_drain_ms) {
    if (out_drain_ms) *out_drain_ms = 0u;
    if (!ctx || !ctx->initialized || !req) return -EINVAL;
    bool mute_down = ((req->flags & 1u) != 0u);

    __atomic_fetch_add(&ctx->route_switch_waiters, 1u, __ATOMIC_ACQ_REL);
    pthread_mutex_lock(&ctx->stream_lock);
    __atomic_fetch_sub(&ctx->route_switch_waiters, 1u, __ATOMIC_RELEASE);
    pthread_mutex_lock(&ctx->profile_lock);
    uint32_t rms = req->ramp_ms ? req->ramp_ms : ctx->profile.headset_mute_ramp_ms;
    ctx->pre_route_mute_armed = mute_down;
    pthread_mutex_unlock(&ctx->profile_lock);
    if (rms == 0u) rms = 15u;
    if (rms > 100u) rms = 100u;

    uint32_t active_render_cnt = 0u;
    uint32_t active_bp_cnt = 0u;
    for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; i++) {
        struct xr_audio_stream *s = &ctx->streams[i];
        if (s->in_use && !s->is_capture && !xr_audio_is_dsd_stream(s)) {
            dijun_mute_ramp_trigger(&s->spk_dsp.mute_ramp, mute_down, rms, s->sample_rate);
            if (mute_down && __atomic_load_n(&s->running, __ATOMIC_ACQUIRE) && !s->paused) {
                active_render_cnt++;
                if (s->bit_perfect_active) {
                    s->bp_preroute_drain_pending = true;
                    active_bp_cnt++;
                }
            } else if (!mute_down) {
                s->bp_preroute_drain_pending = false;
            }
        }
    }
    pthread_mutex_unlock(&ctx->stream_lock);

    uint32_t rem_ms = (mute_down && active_render_cnt > 0u) ? rms : 0u;
    if (out_drain_ms) *out_drain_ms = rem_ms;
    __atomic_fetch_add(&ctx->stat_preroute_mutes, 1u, __ATOMIC_RELAXED);
    bridge_diag_logf("pre_route_mute mute_down=%d ramp_ms=%u active=%u bp=%u drain_ms=%u next_route=%u",
                     (int)mute_down, rms, active_render_cnt, active_bp_cnt, rem_ms, req->next_route_id);
    return 0;
}

int xr_audio_pre_route_mute(struct xr_audio_ctx *ctx, const struct dijun_audio_preroute_mute_req *req) {
    return xr_audio_pre_route_mute_ex(ctx, req, NULL);
}

/* ---------------- R4P10-W6: Cross-Process BT Spatializer <-> spatial audio effect Acoustic Mutex ---------------- */

int xr_audio_set_spatial_mutex_owned(struct xr_audio_ctx *ctx,
                                     const struct dijun_audio_spatial_mutex_cfg *req,
                                     uint32_t peer_pid,
                                     uint64_t owner_token,
                                     struct dijun_audio_spatial_mutex_cfg *out) {
    if (!ctx || !ctx->initialized || !req) return -EINVAL;
    bool force_clear = ((req->flags & DIJUN_SPAT_MUTEX_FLAG_FORCE_CLEAR) != 0u);
    bool want_bypass = !force_clear && ((req->dax3_spatial_bypass != 0u) || (req->spatial_active != 0u));

    uint32_t cur_route = __atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE);
    uint32_t cur_cmode = __atomic_load_n(&ctx->call_mode, __ATOMIC_ACQUIRE);
    bool route_allows_spatial = (cur_route == DIJUN_AUDIO_ROUTE_BT_A2DP) &&
                                (cur_cmode != DIJUN_AUDIO_MODE_IN_CALL) &&
                                (cur_cmode != DIJUN_AUDIO_MODE_IN_COMMUNICATION);
    if (want_bypass && !route_allows_spatial) {
        /* Fail-Closed: never engage spatial audio effect bypass on non-BT routes or during active voice/VoIP call */
        want_bypass = false;
    }

    bool apply_bypass_call = false;
    bool next_bypass_val = false;
    pthread_mutex_lock(&ctx->profile_lock);
    bool prev_bypass = (ctx->spatial_mutex.dax3_spatial_bypass != 0u);
    if (want_bypass) {
        ctx->spatial_mutex.dax3_spatial_bypass  = 1u;
        ctx->spatial_mutex.spatial_active       = (req->spatial_active != 0u) ? 1u : 1u;
        ctx->spatial_mutex.head_tracking_active = (req->head_tracking_active != 0u) ? 1u : 0u;
        ctx->spatial_mutex.bt_codec_type        = req->bt_codec_type;
        ctx->spatial_mutex.owner_pid            = req->owner_pid ? req->owner_pid : peer_pid;
        ctx->spatial_mutex.active_out_route     = cur_route;
        ctx->spatial_mutex.flags                = 0u;
        ctx->spatial_mutex_owner_token          = owner_token;
        ctx->spatial_mutex_epoch++;
        if (!prev_bypass) {
            ctx->spatial_mutex.mutex_transitions++;
        }
        apply_bypass_call = true;
        next_bypass_val = true;
    } else {
        /* Only the owning connection token (or explicit force_clear / non-BT route enforcement)
         * may release an active spatial mutex; prevents stale clients from clobbering live owners. */
        bool may_release = force_clear || !route_allows_spatial ||
                           (ctx->spatial_mutex_owner_token == 0ull) ||
                           (owner_token != 0ull && ctx->spatial_mutex_owner_token == owner_token);
        if (may_release) {
            ctx->spatial_mutex.dax3_spatial_bypass  = 0u;
            ctx->spatial_mutex.spatial_active       = 0u;
            ctx->spatial_mutex.head_tracking_active = 0u;
            ctx->spatial_mutex.bt_codec_type        = DIJUN_BT_CODEC_UNKNOWN;
            ctx->spatial_mutex.owner_pid            = 0u;
            ctx->spatial_mutex.flags                = 0u;
            ctx->spatial_mutex_owner_token          = 0ull;
            ctx->spatial_mutex_epoch++;
            if (prev_bypass) {
                ctx->spatial_mutex.mutex_transitions++;
            }
            apply_bypass_call = true;
            next_bypass_val = false;
        }
        ctx->spatial_mutex.active_out_route = cur_route;
    }
    struct dijun_audio_spatial_mutex_cfg snap = ctx->spatial_mutex;
    uint32_t epoch = ctx->spatial_mutex_epoch;
    pthread_mutex_unlock(&ctx->profile_lock);

    if (apply_bypass_call) {
        (void)xr_spatial_dap_set_spatial_bypass(&ctx->spatial_dap, next_bypass_val);
    }
    if (out) *out = snap;
    bridge_diag_logf("spatial_mutex bypass=%u spatial=%u ht=%u codec=%u owner=%u tok=%llu epoch=%u route=%u trans=%u",
                     snap.dax3_spatial_bypass, snap.spatial_active, snap.head_tracking_active,
                     snap.bt_codec_type, snap.owner_pid, (unsigned long long)owner_token,
                     epoch, snap.active_out_route, snap.mutex_transitions);
    return 0;
}

int xr_audio_set_spatial_mutex(struct xr_audio_ctx *ctx,
                               const struct dijun_audio_spatial_mutex_cfg *req,
                               uint32_t peer_pid,
                               struct dijun_audio_spatial_mutex_cfg *out) {
    return xr_audio_set_spatial_mutex_owned(ctx, req, peer_pid, 0ull, out);
}

void xr_audio_get_spatial_mutex(struct xr_audio_ctx *ctx,
                                struct dijun_audio_spatial_mutex_cfg *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!ctx || !ctx->initialized) return;
    uint32_t cur_route = __atomic_load_n(&ctx->active_out_route, __ATOMIC_ACQUIRE);
    pthread_mutex_lock(&ctx->profile_lock);
    *out = ctx->spatial_mutex;
    out->active_out_route = cur_route;
    pthread_mutex_unlock(&ctx->profile_lock);
}

void xr_audio_release_spatial_mutex_by_token(struct xr_audio_ctx *ctx, uint64_t owner_token) {
    if (!ctx || !ctx->initialized || owner_token == 0ull) return;
    bool should_clear = false;
    uint32_t old_pid = 0u;
    pthread_mutex_lock(&ctx->profile_lock);
    if (ctx->spatial_mutex.dax3_spatial_bypass != 0u &&
        ctx->spatial_mutex_owner_token == owner_token) {
        old_pid = ctx->spatial_mutex.owner_pid;
        ctx->spatial_mutex.dax3_spatial_bypass = 0u;
        ctx->spatial_mutex.spatial_active = 0u;
        ctx->spatial_mutex.head_tracking_active = 0u;
        ctx->spatial_mutex.bt_codec_type = DIJUN_BT_CODEC_UNKNOWN;
        ctx->spatial_mutex.owner_pid = 0u;
        ctx->spatial_mutex_owner_token = 0ull;
        ctx->spatial_mutex_epoch++;
        ctx->spatial_mutex.mutex_transitions++;
        should_clear = true;
    }
    pthread_mutex_unlock(&ctx->profile_lock);
    if (should_clear) {
        (void)xr_spatial_dap_set_spatial_bypass(&ctx->spatial_dap, false);
        bridge_diag_logf("spatial_mutex auto_reap_clear tok=%llu owner=%u",
                         (unsigned long long)owner_token, old_pid);
    }
}

void xr_audio_release_spatial_mutex_on_reap(struct xr_audio_ctx *ctx, uint32_t peer_pid) {
    if (!ctx || !ctx->initialized) return;
    bool should_clear = false;
    pthread_mutex_lock(&ctx->profile_lock);
    if (ctx->spatial_mutex.dax3_spatial_bypass != 0u &&
        ctx->spatial_mutex_owner_token == 0ull &&
        (peer_pid == 0u || ctx->spatial_mutex.owner_pid == 0u || ctx->spatial_mutex.owner_pid == peer_pid)) {
        ctx->spatial_mutex.dax3_spatial_bypass = 0u;
        ctx->spatial_mutex.spatial_active = 0u;
        ctx->spatial_mutex.head_tracking_active = 0u;
        ctx->spatial_mutex.bt_codec_type = DIJUN_BT_CODEC_UNKNOWN;
        ctx->spatial_mutex.owner_pid = 0u;
        ctx->spatial_mutex_epoch++;
        ctx->spatial_mutex.mutex_transitions++;
        should_clear = true;
    }
    pthread_mutex_unlock(&ctx->profile_lock);
    if (should_clear) {
        (void)xr_spatial_dap_set_spatial_bypass(&ctx->spatial_dap, false);
        bridge_diag_logf("spatial_mutex auto_reap_clear owner=%u", peer_pid);
    }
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
