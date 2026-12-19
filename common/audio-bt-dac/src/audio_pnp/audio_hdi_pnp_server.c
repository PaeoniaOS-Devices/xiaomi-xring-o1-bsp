/* SPDX-License-Identifier: Apache-2.0
 * audio_hdi_pnp_server.c - Pure-OHOS-musl HDF Audio PNP Driver
 * Target: /vendor/lib64/libhdi_audio_pnp_server.z.so (loaded inside audio_host)
 *
 * Disassembly-verified against HarmonyOS 207.0.0.115 libaudio_policy_service.z.so
 * (OnPnpDeviceStatusChanged @ 0x2014b0..0x2023a4, .rodata @ 0x65d40):
 *   Format:
 *     "EVENT_TYPE=%u;DEVICE_TYPE=%u;DEVICE_ROLE=%d;EVENT_NAME=%s;DEVICE_ADDRESS=%s;ANAHS_NAME=%s;"
 *   Wire DEVICE_TYPE -> AudioStandard::DeviceType (0x2022ec):
 *     2    (HEADPHONE)    -> 4  (DEVICE_TYPE_WIRED_HEADPHONES)
 *     4    (HEADSET)      -> 3  (DEVICE_TYPE_WIRED_HEADSET)
 *     8    (USB_HEADSET)  -> 22 (DEVICE_TYPE_USB_HEADSET)
 *     1024 (DP_DEVICE)    -> 27 (DEVICE_TYPE_DP)
 *   Dispatches BOTH output (DEVICE_ROLE=2) and input microphone (DEVICE_ROLE=1, when has_mic=1)
 *   on plug (EVENT_TYPE=1) and unplug (EVENT_TYPE=2), with pure blocking poll(-1) (BH13 0% idle CPU).
 *
 * Strictly:
 *   - DT_NEEDED = [libc.so] ONLY
 *   - ZERO abort(), assert(), exit(), fchmod(), emutls
 *   - PAC+BTI clean, FULL RELRO, TEXTREL=0
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <unistd.h>

#define DIJUN_AUDIO_PNP_STATE_DEFAULT "/data/vendor/dijun/audio_pnp.state"

/* OHOS HDF ABI-exact layout matching drivers_hdf_core hdf_device_desc.h */
struct HdfObject {
    int32_t objectId;
};

struct HdfDeviceObject;
struct HdfSBuf;

struct HdfDeviceIoClient {
    struct HdfDeviceObject *device;
    void *priv;
};

struct IDeviceIoService {
    struct HdfObject object;
    int32_t (*Open)(struct HdfDeviceIoClient *client);
    int32_t (*Dispatch)(struct HdfDeviceIoClient *client, int cmdId,
                        struct HdfSBuf *data, struct HdfSBuf *reply);
    void (*Release)(struct HdfDeviceIoClient *client);
};

struct HdfDeviceObject {
    struct IDeviceIoService *service;
    const void *property;
    uint16_t deviceClass;
    void *priv;
};

struct HdfDriverEntry {
    int32_t moduleVersion;
    const char *moduleName;
    int32_t (*Bind)(struct HdfDeviceObject *deviceObject);
    int32_t (*Init)(struct HdfDeviceObject *deviceObject);
    void (*Release)(struct HdfDeviceObject *deviceObject);
};

enum dijun_pnp_event_type {
    DIJUN_PNP_EVENT_ADD    = 1,
    DIJUN_PNP_EVENT_REMOVE = 2,
};

enum dijun_pnp_device_role {
    DIJUN_PNP_ROLE_INPUT  = 1,
    DIJUN_PNP_ROLE_OUTPUT = 2,
};

enum dijun_pnp_device_type {
    DIJUN_PNP_DEV_HEADPHONE   = 2,    /* 3-pole -> DEVICE_TYPE_WIRED_HEADPHONES(4) */
    DIJUN_PNP_DEV_HEADSET     = 4,    /* 4-pole -> DEVICE_TYPE_WIRED_HEADSET(3) */
    DIJUN_PNP_DEV_USB_HEADSET = 8,    /* USB-C  -> DEVICE_TYPE_USB_HEADSET(22) */
    DIJUN_PNP_DEV_DP          = 1024, /* DP-1   -> DEVICE_TYPE_DP(27) */
};

struct dijun_pnp_parsed_state {
    int      event_type;      /* 1=ADD, 2=REMOVE */
    int      pnp_device_type; /* 2, 4, 8, 1024 */
    int      ohos_device_type;/* 4, 3, 22, 27 */
    int      has_mic;         /* 1 if headset/USB has capture mic */
    int      card_idx;        /* 0 for analog/DP, >=1 for USB card */
    int      dev_idx;         /* ALSA device index (default 0) */
    uint32_t route_id;
    uint32_t in_route_id;
    uint64_t seq;
    char     device_name[64];
};

typedef int (*fn_hdf_set_serv_info_t)(struct HdfDeviceObject *dev, const char *info);
typedef int (*fn_hdf_update_dev_t)(struct HdfDeviceObject *dev);

struct pnp_runtime {
    pthread_mutex_t        mu;
    struct HdfDeviceObject *dev;
    fn_hdf_set_serv_info_t set_serv_info;
    fn_hdf_update_dev_t    update_dev;
    int                    stop_efd;
    int                    inot_fd;
    pthread_t              thr;
    bool                   thr_started;
    uint64_t               last_seq;
    int                    last_event_type;
    int                    last_pnp_dev_type;
    int                    last_card_idx;
    int                    last_dev_idx;
    bool                   last_has_mic;
    bool                   active_plugged;
    bool                   active_has_mic;
    int                    active_pnp_dev_type;
    int                    active_card_idx;
    int                    active_dev_idx;
    char                   active_name[64];
    uint64_t               notify_count;
    char                   state_path[PATH_MAX];
};

static struct pnp_runtime g_pnp = {
    .mu = PTHREAD_MUTEX_INITIALIZER,
    .dev = NULL,
    .set_serv_info = NULL,
    .update_dev = NULL,
    .stop_efd = -1,
    .inot_fd = -1,
    .thr_started = false,
    .last_seq = 0ULL,
    .last_event_type = 0,
    .last_pnp_dev_type = 0,
    .active_plugged = false,
    .active_has_mic = false,
    .active_pnp_dev_type = 0,
    .active_card_idx = 0,
    .active_dev_idx = 0,
    .notify_count = 0ULL,
};

static void trim_line_end(char *s) {
    if (!s) return;
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r' || s[n - 1] == ' ' || s[n - 1] == '\t')) {
        s[--n] = '\0';
    }
}

static void sanitize_token(const char *src, const char *fallback, char *dst, size_t cap) {
    if (!dst || cap == 0u) return;
    const char *s = (src && src[0] != '\0') ? src : fallback;
    if (!s || s[0] == '\0') s = "audio_pnp";
    size_t o = 0u;
    for (size_t i = 0u; s[i] != '\0' && o + 1u < cap; i++) {
        unsigned char ch = (unsigned char)s[i];
        if (ch == ';' || ch == '=' || ch == ' ' || ch == '\t' || ch < 0x20u || ch > 0x7Eu) {
            dst[o++] = '_';
        } else {
            dst[o++] = (char)ch;
        }
    }
    if (o == 0u && cap > 1u) {
        dst[o++] = 'p';
    }
    dst[o] = '\0';
}

static const char *default_event_name_for_type(int pnp_dev_type) {
    switch (pnp_dev_type) {
    case DIJUN_PNP_DEV_HEADSET:     return "headset";
    case DIJUN_PNP_DEV_HEADPHONE:   return "headphone";
    case DIJUN_PNP_DEV_USB_HEADSET: return "usb_headset";
    case DIJUN_PNP_DEV_DP:          return "dp_audio";
    default:                        return "headset";
    }
}

static int normalize_pnp_device_type(int raw_type) {
    if (raw_type == 0x4000) return DIJUN_PNP_DEV_DP; /* Normalize legacy 0x4000 -> .115 wire 1024 */
    if (raw_type == 3) return DIJUN_PNP_DEV_HEADSET;
    if (raw_type == 22) return DIJUN_PNP_DEV_USB_HEADSET;
    return raw_type;
}

static int pnp_open_parent_opath(const char *path, char *leaf_out, size_t leaf_cap) {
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

static bool pnp_normalize_parent_dir(const char *state_path,
                                     char *dir_out, size_t dir_cap,
                                     char *base_out, size_t base_cap) {
    if (!state_path || state_path[0] == '\0' || !dir_out || dir_cap < 2u ||
        !base_out || base_cap < 2u) {
        return false;
    }
    size_t plen = strlen(state_path);
    if (state_path[plen - 1u] == '/') return false;

    const char *p = state_path;
    bool is_abs = (*p == '/');
    while (*p == '/') p++;
    if (*p == '\0') return false;

    size_t dlen = 0u;
    if (is_abs) dir_out[dlen++] = '/';
    dir_out[dlen] = '\0';
    bool has_parent = is_abs;

    for (;;) {
        const char *seg = p;
        while (*p != '\0' && *p != '/') p++;
        size_t slen = (size_t)(p - seg);
        const char *next = p;
        while (*next == '/') next++;
        bool is_last = (*next == '\0');

        if (slen == 0u || (slen == 2u && seg[0] == '.' && seg[1] == '.')) return false;
        if (slen == 1u && seg[0] == '.') {
            if (is_last) return false;
            p = next;
            continue;
        }
        if (is_last) {
            if (slen >= base_cap || !has_parent) return false;
            memcpy(base_out, seg, slen);
            base_out[slen] = '\0';
            return true;
        }
        if (dlen > 0u && dir_out[dlen - 1u] != '/') {
            if (dlen + 1u >= dir_cap) return false;
            dir_out[dlen++] = '/';
        }
        if (dlen + slen >= dir_cap) return false;
        memcpy(dir_out + dlen, seg, slen);
        dlen += slen;
        dir_out[dlen] = '\0';
        has_parent = true;
        p = next;
    }
}

static bool pnp_parse_int_strict(const char *s, int *out) {
    if (!s || !out) return false;
    while (*s == ' ' || *s == '\t') s++;
    if (*s == '\0') return false;
    char *endp = NULL;
    errno = 0;
    long v = strtol(s, &endp, 10);
    if (errno == ERANGE || endp == s || *endp != '\0' || v < INT_MIN || v > INT_MAX) {
        return false;
    }
    *out = (int)v;
    return true;
}

static bool pnp_parse_u32_strict(const char *s, uint32_t *out) {
    if (!s || !out) return false;
    while (*s == ' ' || *s == '\t') s++;
    if (*s == '\0' || *s == '-') return false;
    char *endp = NULL;
    errno = 0;
    unsigned long v = strtoul(s, &endp, 10);
    if (errno == ERANGE || endp == s || *endp != '\0' || v > UINT32_MAX) {
        return false;
    }
    *out = (uint32_t)v;
    return true;
}

static bool pnp_parse_u64_strict(const char *s, uint64_t *out) {
    if (!s || !out) return false;
    while (*s == ' ' || *s == '\t') s++;
    if (*s == '\0' || *s == '-') return false;
    char *endp = NULL;
    errno = 0;
    unsigned long long v = strtoull(s, &endp, 10);
    if (errno == ERANGE || endp == s || *endp != '\0') {
        return false;
    }
    *out = (uint64_t)v;
    return true;
}

static int pnp_open_inotify_for_state(const char *state_path, int *out_err) {
    if (out_err) *out_err = 0;
    char dir_buf[PATH_MAX];
    char base_buf[256];
    if (!pnp_normalize_parent_dir(state_path, dir_buf, sizeof(dir_buf), base_buf, sizeof(base_buf))) {
        if (out_err) *out_err = -EINVAL;
        return -1;
    }
    /* Reject symlinked ancestor directories while supporting 0711/0771 +x-only parents */
    char leaf_chk[256];
    int dfd = pnp_open_parent_opath(state_path, leaf_chk, sizeof(leaf_chk));
    if (dfd < 0) {
        if (out_err) *out_err = dfd;
        return -1;
    }
    close(dfd);

    int fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (fd < 0) {
        if (out_err) *out_err = -errno;
        return -1;
    }
    if (inotify_add_watch(fd, dir_buf,
                          IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE |
                          IN_DELETE_SELF | IN_MOVE_SELF |
                          IN_ONLYDIR | IN_DONT_FOLLOW) < 0) {
        int e = -errno;
        close(fd);
        if (out_err) *out_err = e ? e : -EIO;
        return -1;
    }
    return fd;
}

__attribute__((visibility("default")))
int dijun_audio_pnp_parse_state_file(const char *path, struct dijun_pnp_parsed_state *out) {
    if (!path || !out) return -EINVAL;
    memset(out, 0, sizeof(*out));
    out->has_mic = -1;
    out->card_idx = -1;

    char leaf[256];
    int dfd = pnp_open_parent_opath(path, leaf, sizeof(leaf));
    if (dfd < 0) return dfd;
    int fd = openat(dfd, leaf, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    int oerr = (fd < 0) ? -errno : 0;
    close(dfd);
    if (fd < 0) return oerr ? oerr : -ENOENT;

    struct stat st;
    if (fstat(fd, &st) != 0) {
        int serr = -errno;
        close(fd);
        return serr ? serr : -EIO;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }

    char buf[1024];
    size_t got = 0u;
    int err = 0;
    while (got + 1u < sizeof(buf)) {
        ssize_t n = read(fd, buf + got, sizeof(buf) - 1u - got);
        if (n > 0) {
            got += (size_t)n;
            continue;
        }
        if (n == 0) break;
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
        err = -errno;
        break;
    }
    close(fd);
    if (err != 0 && got == 0u) return err;
    if (got == 0u) return -ENODATA;
    if (memchr(buf, '\0', got) != NULL) return -EPROTO;
    buf[got] = '\0';

    char *save = NULL;
    for (char *ln = strtok_r(buf, "\n", &save); ln != NULL; ln = strtok_r(NULL, "\n", &save)) {
        while (*ln == ' ' || *ln == '\t') ln++;
        if (*ln == '#' || *ln == '\0') continue;
        char *eq = strchr(ln, '=');
        if (!eq) continue;
        *eq = '\0';
        char *k = ln;
        char *v = eq + 1;
        trim_line_end(k);
        while (*v == ' ' || *v == '\t') v++;
        trim_line_end(v);
        int iv = 0;
        uint32_t u32 = 0u;
        uint64_t u64 = 0ULL;
        if (strcmp(k, "event_type") == 0) {
            if (pnp_parse_int_strict(v, &iv)) out->event_type = iv;
        } else if (strcmp(k, "pnp_device_type") == 0) {
            if (pnp_parse_int_strict(v, &iv)) out->pnp_device_type = normalize_pnp_device_type(iv);
        } else if (strcmp(k, "ohos_device_type") == 0) {
            if (pnp_parse_int_strict(v, &iv)) out->ohos_device_type = iv;
        } else if (strcmp(k, "has_mic") == 0) {
            if (pnp_parse_int_strict(v, &iv) && (iv == 0 || iv == 1)) out->has_mic = iv;
        } else if (strcmp(k, "card_idx") == 0 || strcmp(k, "usb_card") == 0) {
            if (pnp_parse_int_strict(v, &iv) && iv >= 0 && iv <= 63) out->card_idx = iv;
        } else if (strcmp(k, "dev_idx") == 0) {
            if (pnp_parse_int_strict(v, &iv) && iv >= 0 && iv <= 63) out->dev_idx = iv;
        } else if (strcmp(k, "route_id") == 0) {
            if (pnp_parse_u32_strict(v, &u32)) out->route_id = u32;
        } else if (strcmp(k, "in_route_id") == 0) {
            if (pnp_parse_u32_strict(v, &u32)) out->in_route_id = u32;
        } else if (strcmp(k, "seq") == 0) {
            if (pnp_parse_u64_strict(v, &u64)) out->seq = u64;
        } else if (strcmp(k, "name") == 0) {
            snprintf(out->device_name, sizeof(out->device_name), "%s", v);
        }
    }

    if (out->event_type != DIJUN_PNP_EVENT_ADD &&
        out->event_type != DIJUN_PNP_EVENT_REMOVE) {
        return -EPROTO;
    }
    if (out->pnp_device_type != DIJUN_PNP_DEV_HEADPHONE &&
        out->pnp_device_type != DIJUN_PNP_DEV_HEADSET &&
        out->pnp_device_type != DIJUN_PNP_DEV_USB_HEADSET &&
        out->pnp_device_type != DIJUN_PNP_DEV_DP) {
        return -EPROTO;
    }
    if (out->card_idx < 0) {
        out->card_idx = (out->pnp_device_type == DIJUN_PNP_DEV_USB_HEADSET) ? 1 : 0;
    }
    if (out->dev_idx < 0) out->dev_idx = 0;
    if (out->has_mic < 0) {
        out->has_mic = (out->pnp_device_type == DIJUN_PNP_DEV_HEADSET ||
                        out->pnp_device_type == DIJUN_PNP_DEV_USB_HEADSET) ? 1 : 0;
    }
    return 0;
}

__attribute__((visibility("default")))
int dijun_audio_pnp_format_servinfo_role(const struct dijun_pnp_parsed_state *st,
                                         int device_role,
                                         char *buf, size_t cap) {
    if (!st || !buf || cap < 96u) return -EINVAL;
    if (device_role != DIJUN_PNP_ROLE_INPUT && device_role != DIJUN_PNP_ROLE_OUTPUT) {
        return -EINVAL;
    }
    if (st->event_type != DIJUN_PNP_EVENT_ADD && st->event_type != DIJUN_PNP_EVENT_REMOVE) {
        return -EINVAL;
    }
    int pnp_type = normalize_pnp_device_type(st->pnp_device_type);
    if (pnp_type <= 0) return -EINVAL;

    char clean_name[64];
    sanitize_token(st->device_name, default_event_name_for_type(pnp_type), clean_name, sizeof(clean_name));

    int card = (st->card_idx >= 0) ? st->card_idx : 0;
    int dev  = (st->dev_idx >= 0) ? st->dev_idx : 0;

    /* Exact 6-field semicolon format verified against .115 libaudio_policy_service.z.so:0x65d40.
     * Note: DEVICE_ADDRESS uses '_' instead of ';' so semicolon tokenizer never splits it! */
    int n = snprintf(buf, cap,
                     "EVENT_TYPE=%u;DEVICE_TYPE=%u;DEVICE_ROLE=%d;"
                     "EVENT_NAME=%s;DEVICE_ADDRESS=card=%d_device=%d;ANAHS_NAME=none;",
                     (unsigned)st->event_type,
                     (unsigned)pnp_type,
                     device_role,
                     clean_name,
                     card,
                     dev);
    return (n > 0 && (size_t)n < cap) ? 0 : -ENOSPC;
}

__attribute__((visibility("default")))
int dijun_audio_pnp_format_servinfo(const struct dijun_pnp_parsed_state *st, char *buf, size_t cap) {
    return dijun_audio_pnp_format_servinfo_role(st, DIJUN_PNP_ROLE_OUTPUT, buf, cap);
}

static bool pnp_emit_one_locked(struct pnp_runtime *rt,
                                const struct dijun_pnp_parsed_state *st,
                                int role) {
    char info[256];
    if (dijun_audio_pnp_format_servinfo_role(st, role, info, sizeof(info)) != 0) return false;
    if (rt->set_serv_info(rt->dev, info) != 0) return false;
    (void)rt->update_dev(rt->dev);
    rt->notify_count++;
    return true;
}

static bool pnp_dispatch_locked(struct pnp_runtime *rt, const struct dijun_pnp_parsed_state *st) {
    if (!rt->dev || !rt->set_serv_info || !rt->update_dev) return false;
    bool st_mic = (st->has_mic > 0);
    if (rt->last_seq != 0ULL && st->seq == rt->last_seq &&
        st->event_type == rt->last_event_type &&
        st->pnp_device_type == rt->last_pnp_dev_type &&
        st->card_idx == rt->last_card_idx &&
        st->dev_idx == rt->last_dev_idx &&
        st_mic == rt->last_has_mic) {
        return false;
    }

    bool ok = false;
    if (st->event_type == DIJUN_PNP_EVENT_ADD) {
        /* If switching directly from one plugged headset to another, cleanly remove prior first */
        if (rt->active_plugged && rt->active_pnp_dev_type != 0 &&
            (rt->active_pnp_dev_type != st->pnp_device_type ||
             rt->active_card_idx != st->card_idx ||
             rt->active_dev_idx != st->dev_idx ||
             rt->active_has_mic != st_mic)) {
            struct dijun_pnp_parsed_state rm_st;
            memset(&rm_st, 0, sizeof(rm_st));
            rm_st.event_type = DIJUN_PNP_EVENT_REMOVE;
            rm_st.pnp_device_type = rt->active_pnp_dev_type;
            rm_st.has_mic = rt->active_has_mic ? 1 : 0;
            rm_st.card_idx = rt->active_card_idx;
            rm_st.dev_idx = rt->active_dev_idx;
            snprintf(rm_st.device_name, sizeof(rm_st.device_name), "%s", rt->active_name);
            bool rm_ok = pnp_emit_one_locked(rt, &rm_st, DIJUN_PNP_ROLE_OUTPUT);
            if (rm_ok && rt->active_has_mic) {
                (void)pnp_emit_one_locked(rt, &rm_st, DIJUN_PNP_ROLE_INPUT);
            }
            if (rm_ok) {
                rt->active_plugged = false;
                rt->active_has_mic = false;
                rt->active_pnp_dev_type = 0;
                rt->active_card_idx = 0;
                rt->active_dev_idx = 0;
                rt->active_name[0] = '\0';
            }
        }

        ok = pnp_emit_one_locked(rt, st, DIJUN_PNP_ROLE_OUTPUT);
        if (ok && st->has_mic > 0) {
            (void)pnp_emit_one_locked(rt, st, DIJUN_PNP_ROLE_INPUT);
        }
        if (ok) {
            rt->active_plugged = true;
            rt->active_has_mic = (st->has_mic > 0);
            rt->active_pnp_dev_type = st->pnp_device_type;
            rt->active_card_idx = st->card_idx;
            rt->active_dev_idx = st->dev_idx;
            snprintf(rt->active_name, sizeof(rt->active_name), "%s", st->device_name);
        }
    } else {
        struct dijun_pnp_parsed_state rm_st = *st;
        if (rt->active_plugged && rt->active_pnp_dev_type != 0) {
            rm_st.pnp_device_type = rt->active_pnp_dev_type;
            rm_st.card_idx = rt->active_card_idx;
            rm_st.dev_idx = rt->active_dev_idx;
            if (rt->active_name[0] != '\0') {
                snprintf(rm_st.device_name, sizeof(rm_st.device_name), "%s", rt->active_name);
            }
        }
        ok = pnp_emit_one_locked(rt, &rm_st, DIJUN_PNP_ROLE_OUTPUT);
        if (ok && (st->has_mic > 0 || rt->active_has_mic)) {
            (void)pnp_emit_one_locked(rt, &rm_st, DIJUN_PNP_ROLE_INPUT);
        }
        if (ok) {
            rt->active_plugged = false;
            rt->active_has_mic = false;
            rt->active_pnp_dev_type = 0;
            rt->active_card_idx = 0;
            rt->active_dev_idx = 0;
            rt->active_name[0] = '\0';
        }
    }

    if (ok) {
        rt->last_seq = st->seq;
        rt->last_event_type = st->event_type;
        rt->last_pnp_dev_type = st->pnp_device_type;
        rt->last_card_idx = st->card_idx;
        rt->last_dev_idx = st->dev_idx;
        rt->last_has_mic = st_mic;
    }
    return ok;
}

__attribute__((visibility("default")))
int dijun_audio_pnp_poll_state_once(const char *state_path,
                                    struct HdfDeviceObject *dev,
                                    fn_hdf_set_serv_info_t set_fn,
                                    fn_hdf_update_dev_t upd_fn,
                                    char *out_info, size_t out_cap) {
    struct dijun_pnp_parsed_state st;
    int rc = dijun_audio_pnp_parse_state_file(state_path, &st);
    if (rc != 0) return rc;

    char info_out[256];
    rc = dijun_audio_pnp_format_servinfo_role(&st, DIJUN_PNP_ROLE_OUTPUT, info_out, sizeof(info_out));
    if (rc != 0) return rc;
    if (out_info && out_cap > 0u) snprintf(out_info, out_cap, "%s", info_out);

    if (dev && set_fn) {
        int s_rc = set_fn(dev, info_out);
        if (s_rc != 0) return s_rc;
    }
    if (dev && upd_fn) {
        (void)upd_fn(dev);
    }

    if (st.has_mic > 0) {
        char info_in[256];
        if (dijun_audio_pnp_format_servinfo_role(&st, DIJUN_PNP_ROLE_INPUT, info_in, sizeof(info_in)) == 0) {
            if (dev && set_fn && set_fn(dev, info_in) == 0 && upd_fn) {
                (void)upd_fn(dev);
            }
        }
    }
    return 0;
}

static void *pnp_watch_worker(void *arg) {
    struct pnp_runtime *rt = (struct pnp_runtime *)arg;
    char state_path[PATH_MAX];
    char dir_unused[PATH_MAX];
    char base_name[256];
    int stop_efd = -1;
    int inot_fd = -1;

    pthread_mutex_lock(&rt->mu);
    snprintf(state_path, sizeof(state_path), "%s", rt->state_path);
    stop_efd = rt->stop_efd;
    inot_fd = rt->inot_fd;
    rt->inot_fd = -1; /* Owned exclusively by worker until return (zero TSan race) */
    pthread_mutex_unlock(&rt->mu);

    if (!pnp_normalize_parent_dir(state_path, dir_unused, sizeof(dir_unused),
                                  base_name, sizeof(base_name))) {
        snprintf(base_name, sizeof(base_name), "audio_pnp.state");
    }

    /* Initial sync if headset/USB DAC was already plugged in before audio_host started */
    struct dijun_pnp_parsed_state init_st;
    if (dijun_audio_pnp_parse_state_file(state_path, &init_st) == 0 &&
        init_st.event_type == DIJUN_PNP_EVENT_ADD) {
        pthread_mutex_lock(&rt->mu);
        (void)pnp_dispatch_locked(rt, &init_st);
        pthread_mutex_unlock(&rt->mu);
    }

    /* Bounded exponential backoff ONLY if inotify watch is lost; once healthy, pure poll(-1)! */
    static const int k_backoff_ms[7] = { 500, 1000, 2000, 4000, 8000, 16000, 30000 };
    size_t retry_idx = 0u;

    for (;;) {
        struct pollfd pfds[2];
        nfds_t nf = 0;
        pfds[nf++] = (struct pollfd){ .fd = stop_efd, .events = POLLIN, .revents = 0 };
        int inot_idx = -1;
        int wait_ms = -1;
        if (inot_fd >= 0) {
            inot_idx = (int)nf;
            pfds[nf++] = (struct pollfd){ .fd = inot_fd, .events = POLLIN, .revents = 0 };
            retry_idx = 0u;
        } else if (retry_idx < (sizeof(k_backoff_ms) / sizeof(k_backoff_ms[0]))) {
            wait_ms = k_backoff_ms[retry_idx];
        }
        /* BH13 zero-idle power invariant: pure blocking poll(-1) when watch active or retries exhausted! */
        int pr = poll(pfds, nf, wait_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pfds[0].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) {
            if (pfds[0].revents & POLLIN) {
                uint64_t v = 0;
                (void)read(stop_efd, &v, sizeof(v));
            }
            break;
        }
        if (pr == 0 && inot_fd < 0) {
            int oerr = 0;
            inot_fd = pnp_open_inotify_for_state(state_path, &oerr);
            if (inot_fd >= 0) {
                retry_idx = 0u;
                struct dijun_pnp_parsed_state cur;
                if (dijun_audio_pnp_parse_state_file(state_path, &cur) == 0) {
                    pthread_mutex_lock(&rt->mu);
                    if (cur.event_type == DIJUN_PNP_EVENT_ADD || rt->active_plugged) {
                        (void)pnp_dispatch_locked(rt, &cur);
                    }
                    pthread_mutex_unlock(&rt->mu);
                }
            } else {
                retry_idx++;
            }
            continue;
        }
        if (inot_idx >= 0 && pfds[inot_idx].revents != 0) {
            bool matched = false;
            bool dead = ((pfds[inot_idx].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0);
            if ((pfds[inot_idx].revents & POLLIN) != 0) {
                char ibuf[1024] __attribute__((aligned(__alignof__(struct inotify_event))));
                for (;;) {
                    ssize_t n = read(inot_fd, ibuf, sizeof(ibuf));
                    if (n < 0) {
                        if (errno == EINTR) continue;
                        if (errno != EAGAIN && errno != EWOULDBLOCK) dead = true;
                        break;
                    }
                    if (n == 0) {
                        dead = true;
                        break;
                    }
                    size_t off = 0u;
                    while (off + sizeof(struct inotify_event) <= (size_t)n) {
                        const struct inotify_event *ev =
                            (const struct inotify_event *)(const void *)(ibuf + off);
                        size_t rem = (size_t)n - off - sizeof(struct inotify_event);
                        if (ev->len > rem) {
                            break;
                        }
                        if ((ev->mask & IN_Q_OVERFLOW) != 0u) {
                            matched = true;
                        }
                        if ((ev->mask & (IN_IGNORED | IN_UNMOUNT | IN_DELETE_SELF | IN_MOVE_SELF)) != 0u) {
                            dead = true;
                        }
                        if (ev->len > 0u && strnlen(ev->name, ev->len) < ev->len &&
                            strcmp(ev->name, base_name) == 0) {
                            matched = true;
                        }
                        off += sizeof(struct inotify_event) + ev->len;
                    }
                }
            }
            if (dead) {
                close(inot_fd);
                inot_fd = -1;
            }
            if (matched) {
                struct dijun_pnp_parsed_state cur;
                if (dijun_audio_pnp_parse_state_file(state_path, &cur) == 0) {
                    pthread_mutex_lock(&rt->mu);
                    (void)pnp_dispatch_locked(rt, &cur);
                    pthread_mutex_unlock(&rt->mu);
                }
            }
        }
    }
    if (inot_fd >= 0) {
        close(inot_fd);
    }
    return NULL;
}

static int32_t pnp_io_open(struct HdfDeviceIoClient *client) {
    (void)client;
    return 0;
}

static int32_t pnp_io_dispatch(struct HdfDeviceIoClient *client, int cmdId,
                               struct HdfSBuf *data, struct HdfSBuf *reply) {
    (void)client;
    (void)cmdId;
    (void)data;
    (void)reply;
    return 0;
}

static void pnp_io_release(struct HdfDeviceIoClient *client) {
    (void)client;
}

static struct IDeviceIoService g_pnp_io_service = {
    .object = { .objectId = 0 },
    .Open = pnp_io_open,
    .Dispatch = pnp_io_dispatch,
    .Release = pnp_io_release,
};

static int32_t audio_pnp_driver_bind(struct HdfDeviceObject *deviceObject) {
    if (!deviceObject) return -1;
    deviceObject->service = &g_pnp_io_service;
    return 0;
}

static int32_t audio_pnp_driver_init(struct HdfDeviceObject *deviceObject) {
    if (!deviceObject) return -1;
    pthread_mutex_lock(&g_pnp.mu);
    if (g_pnp.thr_started) {
        pthread_mutex_unlock(&g_pnp.mu);
        return 0;
    }
    g_pnp.dev = deviceObject;
    const char *env_p = getenv("DIJUN_AUDIO_PNP_STATE_PATH");
    const char *src_p = (env_p && env_p[0]) ? env_p : DIJUN_AUDIO_PNP_STATE_DEFAULT;
    int pn = snprintf(g_pnp.state_path, sizeof(g_pnp.state_path), "%s", src_p);
    if (pn <= 0 || (size_t)pn >= sizeof(g_pnp.state_path)) {
        g_pnp.state_path[0] = '\0';
        pthread_mutex_unlock(&g_pnp.mu);
        return 0;
    }

    g_pnp.set_serv_info = (fn_hdf_set_serv_info_t)dlsym(RTLD_DEFAULT, "HdfDeviceObjectSetServInfo");
    g_pnp.update_dev = (fn_hdf_update_dev_t)dlsym(RTLD_DEFAULT, "HdfDeviceObjectUpdate");
    g_pnp.stop_efd = eventfd(0u, EFD_NONBLOCK | EFD_CLOEXEC);
    int inot_err = 0;
    g_pnp.inot_fd = pnp_open_inotify_for_state(g_pnp.state_path, &inot_err);

    /* Launch worker when watch is active OR during early cold boot when parent dir is -ENOENT
     * (worker uses bounded 500ms..30s exponential backoff then parks on poll(-1)).
     * Fail closed on symlink/traversal (-ELOOP/-EPERM) or invalid paths. */
    if (g_pnp.stop_efd >= 0 && (g_pnp.inot_fd >= 0 || inot_err == -ENOENT)) {
        if (pthread_create(&g_pnp.thr, NULL, pnp_watch_worker, &g_pnp) == 0) {
            g_pnp.thr_started = true;
        }
    }
    if (!g_pnp.thr_started) {
        if (g_pnp.inot_fd >= 0) { close(g_pnp.inot_fd); g_pnp.inot_fd = -1; }
        if (g_pnp.stop_efd >= 0) { close(g_pnp.stop_efd); g_pnp.stop_efd = -1; }
    }
    pthread_mutex_unlock(&g_pnp.mu);
    return 0;
}

static void audio_pnp_driver_release(struct HdfDeviceObject *deviceObject) {
    (void)deviceObject;
    pthread_t thr = 0;
    bool join_it = false;

    pthread_mutex_lock(&g_pnp.mu);
    if (g_pnp.thr_started) {
        uint64_t one = 1ULL;
        if (g_pnp.stop_efd >= 0) (void)write(g_pnp.stop_efd, &one, sizeof(one));
        thr = g_pnp.thr;
        g_pnp.thr_started = false;
        join_it = true;
    }
    pthread_mutex_unlock(&g_pnp.mu);

    if (join_it) {
        pthread_join(thr, NULL);
    }

    pthread_mutex_lock(&g_pnp.mu);
    if (g_pnp.inot_fd >= 0) { close(g_pnp.inot_fd); g_pnp.inot_fd = -1; }
    if (g_pnp.stop_efd >= 0) { close(g_pnp.stop_efd); g_pnp.stop_efd = -1; }
    g_pnp.dev = NULL;
    g_pnp.last_seq = 0ULL;
    g_pnp.last_event_type = 0;
    g_pnp.last_pnp_dev_type = 0;
    g_pnp.last_card_idx = 0;
    g_pnp.last_dev_idx = 0;
    g_pnp.last_has_mic = false;
    g_pnp.active_plugged = false;
    g_pnp.active_has_mic = false;
    g_pnp.active_pnp_dev_type = 0;
    g_pnp.active_card_idx = 0;
    g_pnp.active_dev_idx = 0;
    g_pnp.active_name[0] = '\0';
    pthread_mutex_unlock(&g_pnp.mu);
}

__attribute__((visibility("default")))
struct HdfDriverEntry driverDesc = {
    .moduleVersion = 1,
    .moduleName = "audio_hdi_pnp_driver",
    .Bind = audio_pnp_driver_bind,
    .Init = audio_pnp_driver_init,
    .Release = audio_pnp_driver_release,
};
