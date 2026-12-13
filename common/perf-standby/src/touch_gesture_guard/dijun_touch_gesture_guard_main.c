/* SPDX-License-Identifier: Apache-2.0
 * dijun_touch_gesture_guard_main.c - Event-Driven /dev/xiaomi-touch & 5s 1Hz AOD Guard
 *
 * BH#13 & #09 (WS-B) Design:
 *   - Pure blocking poll(-1) when settled (no pending backoff, no active timer) -> 0 wakeups (#10B).
 *   - Event-driven inotify watches vendor_dir {aod_gesture.conf, aod.conf, touch_profile.conf,
 *     sensor_als_prox.state} + tp_host_dir {tp_feature.state} + parent dirs for directory recreation
 *     and atomic rename (IN_MOVED_TO | IN_CLOSE_WRITE), never self-triggering on touch_aod.state.
 *   - Sole /dev/xiaomi-touch mode writer (Option A relay); does NOT consume KEY_GOTO (354)
 *     (owned solely by dijun_smart_aod_daemon).
 *   - Rejects regular sysfs files & symlinks from poll(); evicts closed/errored fds immediately.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "touch_aod_core.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/input.h>
#include <linux/netlink.h>
#include <linux/uinput.h>
#include <poll.h>
#include <stdbool.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define TOUCH_GUARD_MAX_EV_FDS 32

static volatile sig_atomic_t g_stop_flag = 0;

static void on_sigterm(int sig) {
    (void)sig;
    g_stop_flag = 1;
}

static uint64_t mono_ms_now(void) {
    struct timespec ts = {0, 0};
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static double touch_proc_cpu_ms(void) {
    struct timespec ts = {0, 0};
    if (clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts) != 0) return 0.0;
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1000000.0;
}

static void touch_write_metrics(const char *path, uint64_t loops, double cpu_ms) {
    if (!path || !path[0]) return;
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return;
    char buf[160];
    int n = snprintf(buf, sizeof(buf),
                     "daemon=dijun_touch_gesture_guard\nloop_iterations=%llu\ncpu_time_ms=%.3f\n",
                     (unsigned long long)loops, cpu_ms);
    if (n > 0) {
        ssize_t w = write(fd, buf, (size_t)n);
        (void)w;
    }
    close(fd);
}

static bool is_touch_policy_filename(const char *name) {
    if (!name || !name[0]) return false;
    return (strcmp(name, "aod_gesture.conf") == 0 ||
            strcmp(name, "aod.conf") == 0 ||
            strcmp(name, "touch_profile.conf") == 0);
}

static bool is_touch_sensor_filename(const char *name) {
    if (!name || !name[0]) return false;
    return (strcmp(name, TOUCH_SENSOR_STATE_FILENAME) == 0);
}

static bool is_touch_tphost_filename(const char *name) {
    if (!name || !name[0]) return false;
    return (strcmp(name, TOUCH_TP_FEATURE_FILENAME) == 0);
}

static bool split_parent_base(const char *dir_path, char *parent_out, size_t pcap,
                              char *base_out, size_t bcap) {
    if (!dir_path || dir_path[0] != '/' || !parent_out || !base_out) return false;
    size_t len = strlen(dir_path);
    while (len > 1U && dir_path[len - 1U] == '/') len--;
    if (len <= 1U) return false;
    const char *last_sl = NULL;
    for (size_t i = 0U; i < len; ++i) {
        if (dir_path[i] == '/') last_sl = dir_path + i;
    }
    if (!last_sl) return false;
    size_t plen = (last_sl == dir_path) ? 1U : (size_t)(last_sl - dir_path);
    size_t blen = (size_t)((dir_path + len) - (last_sl + 1));
    if (blen == 0U || plen >= pcap || blen >= bcap) return false;
    memcpy(parent_out, dir_path, plen);
    parent_out[plen] = '\0';
    memcpy(base_out, last_sl + 1, blen);
    base_out[blen] = '\0';
    return (strcmp(base_out, ".") != 0 && strcmp(base_out, "..") != 0);
}

typedef struct {
    int  fd;
    char vendor_dir[256];
    char vendor_parent[256];
    char vendor_base[128];
    int  wd_vendor;
    int  wd_vendor_parent;

    bool watch_tphost;
    char tphost_dir[256];
    char tphost_parent[256];
    char tphost_base[128];
    int  wd_tphost;
    int  wd_tphost_parent;
} touch_ino_set_t;

#define TOUCH_DIR_WATCH_MASK \
    (IN_CLOSE_WRITE | IN_MOVED_TO | IN_DELETE | IN_DELETE_SELF | IN_MOVE_SELF | IN_ONLYDIR | IN_DONT_FOLLOW)
#define TOUCH_PARENT_WATCH_MASK \
    (IN_CREATE | IN_MOVED_TO | IN_ONLYDIR | IN_DONT_FOLLOW)

#define TOUCH_INO_POLICY  (1U << 0)
#define TOUCH_INO_SENSOR  (1U << 1)
#define TOUCH_INO_TPHOST  (1U << 2)

static void touch_ino_attach_dirs(touch_ino_set_t *iset, unsigned int *dirty_out) {
    if (!iset || iset->fd < 0) return;
    if (iset->wd_vendor < 0 && iset->vendor_dir[0]) {
        int wd = inotify_add_watch(iset->fd, iset->vendor_dir, TOUCH_DIR_WATCH_MASK);
        if (wd >= 0) {
            iset->wd_vendor = wd;
            if (dirty_out) *dirty_out |= (TOUCH_INO_POLICY | TOUCH_INO_SENSOR);
        }
    }
    if (iset->wd_vendor_parent < 0 && iset->vendor_parent[0]) {
        iset->wd_vendor_parent = inotify_add_watch(iset->fd, iset->vendor_parent,
                                                   TOUCH_PARENT_WATCH_MASK);
    }
    if (iset->watch_tphost) {
        if (iset->wd_tphost < 0 && iset->tphost_dir[0]) {
            int wd = inotify_add_watch(iset->fd, iset->tphost_dir, TOUCH_DIR_WATCH_MASK);
            if (wd >= 0) {
                iset->wd_tphost = wd;
                if (dirty_out) *dirty_out |= TOUCH_INO_TPHOST;
            }
        }
        if (iset->wd_tphost_parent < 0 && iset->tphost_parent[0]) {
            iset->wd_tphost_parent = inotify_add_watch(iset->fd, iset->tphost_parent,
                                                       TOUCH_PARENT_WATCH_MASK);
        }
    }
}

static void strip_single_trailing_slash(char *s) {
    if (!s) return;
    size_t n = strlen(s);
    if (n > 1U && s[n - 1U] == '/' && s[n - 2U] != '/') {
        s[n - 1U] = '\0';
    }
}

static void touch_ino_init(touch_ino_set_t *iset, const char *vendor_dir,
                           const char *tphost_dir, bool watch_tphost) {
    memset(iset, 0, sizeof(*iset));
    iset->fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    iset->wd_vendor = -1;
    iset->wd_vendor_parent = -1;
    iset->wd_tphost = -1;
    iset->wd_tphost_parent = -1;
    iset->watch_tphost = watch_tphost;
    if (vendor_dir && vendor_dir[0]) {
        snprintf(iset->vendor_dir, sizeof(iset->vendor_dir), "%s", vendor_dir);
        strip_single_trailing_slash(iset->vendor_dir);
        (void)split_parent_base(iset->vendor_dir, iset->vendor_parent, sizeof(iset->vendor_parent),
                                iset->vendor_base, sizeof(iset->vendor_base));
    }
    if (watch_tphost && tphost_dir && tphost_dir[0]) {
        snprintf(iset->tphost_dir, sizeof(iset->tphost_dir), "%s", tphost_dir);
        strip_single_trailing_slash(iset->tphost_dir);
        (void)split_parent_base(iset->tphost_dir, iset->tphost_parent, sizeof(iset->tphost_parent),
                                iset->tphost_base, sizeof(iset->tphost_base));
    }
    if (iset->fd >= 0) {
        touch_ino_attach_dirs(iset, NULL);
        if (iset->wd_vendor < 0 && iset->wd_vendor_parent < 0 &&
            iset->wd_tphost < 0 && iset->wd_tphost_parent < 0) {
            close(iset->fd);
            iset->fd = -1;
        }
    }
}

static void touch_ino_close(touch_ino_set_t *iset) {
    if (!iset) return;
    if (iset->fd >= 0) {
        close(iset->fd);
        iset->fd = -1;
    }
    iset->wd_vendor = -1;
    iset->wd_vendor_parent = -1;
    iset->wd_tphost = -1;
    iset->wd_tphost_parent = -1;
}

static unsigned int drain_touch_inotify(touch_ino_set_t *iset, bool *out_dead) {
    unsigned int flags = 0U;
    if (!iset || iset->fd < 0) return 0U;
    char ibuf[4096] __attribute__((aligned(__alignof__(struct inotify_event))));
    bool reattach = false;

    for (int iter = 0; iter < 64; ++iter) {
        ssize_t n = read(iset->fd, ibuf, sizeof(ibuf));
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno != EAGAIN && errno != EWOULDBLOCK && out_dead) {
                *out_dead = true;
            }
            break;
        }
        if (n == 0) {
            if (out_dead) *out_dead = true;
            break;
        }
        size_t off = 0U;
        while (off + sizeof(struct inotify_event) <= (size_t)n) {
            const struct inotify_event *ev =
                (const struct inotify_event *)(const void *)(ibuf + off);
            size_t step = sizeof(struct inotify_event) + (size_t)ev->len;
            if (step > (size_t)n - off) break;

            if ((ev->mask & IN_Q_OVERFLOW) != 0U) {
                flags |= TOUCH_INO_POLICY | TOUCH_INO_SENSOR;
                if (iset->watch_tphost) flags |= TOUCH_INO_TPHOST;
                reattach = true;
                off += step;
                continue;
            }

            const char *ename = (ev->len > 0U && ev->name[0] != '\0') ? ev->name : NULL;
            if (ev->len > 0U && memchr(ev->name, '\0', ev->len) == NULL) {
                ename = NULL;
            }

            if (ev->wd == iset->wd_vendor && iset->wd_vendor >= 0) {
                if ((ev->mask & (IN_DELETE_SELF | IN_MOVE_SELF | IN_IGNORED | IN_UNMOUNT)) != 0U) {
                    if ((ev->mask & IN_IGNORED) == 0U) {
                        (void)inotify_rm_watch(iset->fd, iset->wd_vendor);
                    }
                    iset->wd_vendor = -1;
                    reattach = true;
                }
                if (ename && (ev->mask & (IN_CLOSE_WRITE | IN_MOVED_TO | IN_DELETE)) != 0U) {
                    if (is_touch_policy_filename(ename)) {
                        flags |= TOUCH_INO_POLICY;
                    } else if ((ev->mask & (IN_CLOSE_WRITE | IN_MOVED_TO)) != 0U &&
                               is_touch_sensor_filename(ename)) {
                        flags |= TOUCH_INO_SENSOR;
                    }
                }
            }

            if (iset->watch_tphost && ev->wd == iset->wd_tphost && iset->wd_tphost >= 0) {
                if ((ev->mask & (IN_DELETE_SELF | IN_MOVE_SELF | IN_IGNORED | IN_UNMOUNT)) != 0U) {
                    if ((ev->mask & IN_IGNORED) == 0U) {
                        (void)inotify_rm_watch(iset->fd, iset->wd_tphost);
                    }
                    iset->wd_tphost = -1;
                    reattach = true;
                }
                if (ename && (ev->mask & (IN_CLOSE_WRITE | IN_MOVED_TO)) != 0U) {
                    if (is_touch_tphost_filename(ename)) {
                        flags |= TOUCH_INO_TPHOST;
                    }
                }
            }

            /* Parent watches share the same wd when vendor_dir & tphost_dir share a parent */
            if (ev->wd == iset->wd_vendor_parent && iset->wd_vendor_parent >= 0) {
                if ((ev->mask & (IN_IGNORED | IN_UNMOUNT)) != 0U) {
                    iset->wd_vendor_parent = -1;
                } else if (ename && (ev->mask & (IN_CREATE | IN_MOVED_TO)) != 0U &&
                           strcmp(ename, iset->vendor_base) == 0) {
                    if (iset->wd_vendor >= 0) {
                        (void)inotify_rm_watch(iset->fd, iset->wd_vendor);
                        iset->wd_vendor = -1;
                    }
                    reattach = true;
                }
            }
            if (iset->watch_tphost && ev->wd == iset->wd_tphost_parent &&
                iset->wd_tphost_parent >= 0) {
                if ((ev->mask & (IN_IGNORED | IN_UNMOUNT)) != 0U) {
                    iset->wd_tphost_parent = -1;
                } else if (ename && (ev->mask & (IN_CREATE | IN_MOVED_TO)) != 0U &&
                           strcmp(ename, iset->tphost_base) == 0) {
                    if (iset->wd_tphost >= 0) {
                        (void)inotify_rm_watch(iset->fd, iset->wd_tphost);
                        iset->wd_tphost = -1;
                    }
                    reattach = true;
                }
            }

            off += step;
        }
    }

    if (reattach && (!out_dead || !*out_dead)) {
        touch_ino_attach_dirs(iset, &flags);
        if (iset->wd_vendor < 0 && iset->wd_vendor_parent < 0 &&
            iset->wd_tphost < 0 && iset->wd_tphost_parent < 0 && out_dead) {
            *out_dead = true;
        }
    }
    return flags;
}

static bool drain_touch_uevent(int nlfd, bool *out_dead, bool *out_input_added) {
    bool relevant = false;
    char ubuf[8192];
    for (int iter = 0; iter < 64; ++iter) {
        ssize_t n = recv(nlfd, ubuf, sizeof(ubuf), MSG_TRUNC);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == ENOBUFS) {
                relevant = true;
                if (out_input_added) *out_input_added = true;
                continue;
            }
            if (errno != EAGAIN && errno != EWOULDBLOCK && out_dead) {
                *out_dead = true;
            }
            break;
        }
        if (n == 0) break;
        size_t avail = (size_t)n;
        if (avail > sizeof(ubuf)) {
            /* Truncated netlink datagram: conservatively trigger rescan & env refresh */
            avail = sizeof(ubuf);
            relevant = true;
            if (out_input_added) *out_input_added = true;
        }
        size_t pos = 0U;
        while (pos < avail) {
            const char *tok = ubuf + pos;
            size_t tlen = strnlen(tok, avail - pos);
            if (tlen >= 22U && memcmp(tok, "SUBSYSTEM=power_supply", 22U) == 0) {
                relevant = true;
            } else if (tlen >= 19U && memcmp(tok, "SUBSYSTEM=backlight", 19U) == 0) {
                relevant = true;
            } else if (tlen >= 13U && memcmp(tok, "SUBSYSTEM=drm", 13U) == 0) {
                relevant = true;
            } else if (tlen >= 15U && memcmp(tok, "SUBSYSTEM=input", 15U) == 0 && out_input_added) {
                *out_input_added = true;
            }
            pos += tlen + 1U;
        }
    }
    return relevant;
}

static bool fd_is_touchscreen_evdev(int fd) {
    unsigned char abs_bits[(ABS_MAX + 7) / 8];
    memset(abs_bits, 0, sizeof(abs_bits));
#if defined(__GLIBC__)
    if (ioctl(fd, (unsigned long)EVIOCGBIT(EV_ABS, sizeof(abs_bits)), abs_bits) < 0) {
#else
    if (ioctl(fd, (int)(uint32_t)EVIOCGBIT(EV_ABS, sizeof(abs_bits)), abs_bits) < 0) {
#endif
        return false;
    }
    return ((abs_bits[ABS_MT_POSITION_X / 8] & (1U << (ABS_MT_POSITION_X % 8))) != 0U);
}

static bool is_strict_event_node_name(const char *name) {
    if (!name || strncmp(name, "event", 5) != 0) return false;
    if (name[5] < '0' || name[5] > '9') return false;
    for (size_t i = 6U; name[i] != '\0'; ++i) {
        if (name[i] < '0' || name[i] > '9') return false;
    }
    return true;
}

static uint32_t rescan_input_evdevs(const char *in_dir,
                                    int ev_fds[TOUCH_GUARD_MAX_EV_FDS],
                                    dev_t ev_devs[TOUCH_GUARD_MAX_EV_FDS],
                                    ino_t ev_inos[TOUCH_GUARD_MAX_EV_FDS],
                                    bool ev_is_touch[TOUCH_GUARD_MAX_EV_FDS],
                                    int *ev_cnt_io) {
    if (!in_dir || !ev_cnt_io) return 0U;
    DIR *idir = opendir(in_dir);
    if (idir) {
        int idfd = dirfd(idir);
        struct dirent *de;
        while (idfd >= 0 && (de = readdir(idir)) != NULL) {
            if (!is_strict_event_node_name(de->d_name)) continue;
            struct stat st;
            if (fstatat(idfd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) continue;
            /* Strictly forbid symlinks and regular files in poll() */
            if (!S_ISCHR(st.st_mode) && !S_ISFIFO(st.st_mode)) continue;

            bool already = false;
            int free_slot = -1;
            for (int i = 0; i < TOUCH_GUARD_MAX_EV_FDS; ++i) {
                if (ev_fds[i] >= 0 && ev_devs[i] == st.st_dev && ev_inos[i] == st.st_ino) {
                    already = true;
                    break;
                }
                if (ev_fds[i] < 0 && free_slot < 0) {
                    free_slot = i;
                }
            }
            if (already || free_slot < 0) continue;

            int efd = openat(idfd, de->d_name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
            if (efd >= 0) {
                struct stat fst;
                bool dup_after_open = false;
                if (fstat(efd, &fst) == 0 && (S_ISCHR(fst.st_mode) || S_ISFIFO(fst.st_mode))) {
                    for (int i = 0; i < TOUCH_GUARD_MAX_EV_FDS; ++i) {
                        if (ev_fds[i] >= 0 && ev_devs[i] == fst.st_dev && ev_inos[i] == fst.st_ino) {
                            dup_after_open = true;
                            break;
                        }
                    }
                    if (!dup_after_open) {
                        ev_fds[free_slot] = efd;
                        ev_devs[free_slot] = fst.st_dev;
                        ev_inos[free_slot] = fst.st_ino;
                        ev_is_touch[free_slot] = S_ISCHR(fst.st_mode) && fd_is_touchscreen_evdev(efd);
                    } else {
                        close(efd);
                    }
                } else {
                    close(efd);
                }
            }
        }
        closedir(idir);
    }

    int high = 0;
    uint32_t touch_cnt = 0U;
    for (int i = 0; i < TOUCH_GUARD_MAX_EV_FDS; ++i) {
        if (ev_fds[i] >= 0) {
            high = i + 1;
            if (ev_is_touch[i]) touch_cnt++;
        }
    }
    *ev_cnt_io = high;
    return touch_cnt;
}

static bool reload_sensor_als_prox_file(touch_aod_ctx_t *ctx, const char *vendor_dir,
                                        uint8_t screen_on) {
    if (!ctx || !vendor_dir || !vendor_dir[0]) return false;
    char sp[384], sbuf[2048];
    int pn = snprintf(sp, sizeof(sp), "%s/%s", vendor_dir, TOUCH_SENSOR_STATE_FILENAME);
    if (pn <= 0 || (size_t)pn >= sizeof(sp)) return false;
    size_t slen = 0U;
    int rrc = touch_aod_read_file_safe(sp, sbuf, sizeof(sbuf), &slen);
    if (rrc == -ENOENT) return false;
    if (rrc != 0 || slen == 0U) {
        ctx->malformed_state_reads++;
        return false;
    }
    uint8_t prox = ctx->prox_near;
    float lux = ctx->ambient_lux;
    uint64_t mms = ctx->sensor_mono_ms;
    uint8_t got_p = 0U, got_l = 0U;
    int prc = touch_aod_parse_sensor_state_text(sbuf, slen, &prox, &lux, &mms, &got_p, &got_l);
    if (prc != 0 && !got_p && !got_l) {
        ctx->malformed_state_reads++;
        return false;
    }
    if (prc == -EBADMSG) {
        ctx->malformed_state_reads++;
    }
    ctx->sensor_mono_ms = mms;
    uint8_t prev_occ = (uint8_t)touch_aod_is_pocket_occluded(ctx);
    touch_aod_update_environment(ctx, prox, lux, screen_on, ctx->on_lockscreen);
    if ((uint8_t)touch_aod_is_pocket_occluded(ctx) != prev_occ) {
        ctx->hw_sync_next_retry_ms = 0ULL;
    }
    return true;
}

static bool reload_tp_feature_file(touch_aod_ctx_t *ctx, const char *tphost_dir, uint64_t now_ms) {
    if (!ctx || !tphost_dir || !tphost_dir[0]) return false;
    char tp[384], tbuf[2048];
    int pn = snprintf(tp, sizeof(tp), "%s/%s", tphost_dir, TOUCH_TP_FEATURE_FILENAME);
    if (pn <= 0 || (size_t)pn >= sizeof(tp)) return false;
    size_t tlen = 0U;
    int rrc = touch_aod_read_file_safe(tp, tbuf, sizeof(tbuf), &tlen);
    if (rrc == -ENOENT) return false;
    if (rrc != 0 || tlen == 0U) {
        ctx->malformed_state_reads++;
        return false;
    }
    return (touch_aod_apply_tp_feature_text(ctx, tbuf, tlen, now_ms) == 0);
}

static int read_sysfs_int(const char *sysfs_root, const char *rel, int def_val);

static uint8_t query_screen_on_pwr_on(const char *sysfs_root, int *bri_out) {
    int bri = read_sysfs_int(sysfs_root, "class/backlight/panel0-backlight/actual_brightness", -1);
    if (bri < 0) {
        bri = read_sysfs_int(sysfs_root, "class/backlight/panel0-backlight/brightness", 0);
    }
    if (bri_out) *bri_out = bri;
    int doze_bl = read_sysfs_int(sysfs_root, "class/mi_display/disp-DSI-0/doze_brightness", 0);
    if (doze_bl == 1 || doze_bl == 2) {
        return 0U; /* DOZE / DOZE_SUSPEND (e.g. HBM 412) is NOT normal PWR_ON */
    }
    return (bri > (int)AOD_HW_MAX_BRIGHTNESS) ? 1U : 0U;
}

static int read_sysfs_int(const char *sysfs_root, const char *rel, int def_val) {
    char p[384], buf[32];
    snprintf(p, sizeof(p), "%s/%s", sysfs_root, rel);
    int fd = open(p, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return def_val;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return def_val;
    }
    ssize_t n = read(fd, buf, sizeof(buf) - 1U);
    close(fd);
    if (n <= 0) return def_val;
    buf[n] = '\0';
    return (int)strtol(buf, NULL, 10);
}

static int setup_uinput_wakeup(void) {
    int fd = open("/dev/uinput", O_WRONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
#if defined(__GLIBC__)
    (void)ioctl(fd, (unsigned long)UI_SET_EVBIT, (unsigned long)EV_KEY);
    (void)ioctl(fd, (unsigned long)UI_SET_EVBIT, (unsigned long)EV_SYN);
    (void)ioctl(fd, (unsigned long)UI_SET_KEYBIT, (unsigned long)TOUCH_KEY_WAKEUP);
    (void)ioctl(fd, (unsigned long)UI_SET_KEYBIT, (unsigned long)TOUCH_KEY_SLEEP);
#else
    (void)ioctl(fd, (int)(uint32_t)UI_SET_EVBIT, (unsigned long)EV_KEY);
    (void)ioctl(fd, (int)(uint32_t)UI_SET_EVBIT, (unsigned long)EV_SYN);
    (void)ioctl(fd, (int)(uint32_t)UI_SET_KEYBIT, (unsigned long)TOUCH_KEY_WAKEUP);
    (void)ioctl(fd, (int)(uint32_t)UI_SET_KEYBIT, (unsigned long)TOUCH_KEY_SLEEP);
#endif

    struct uinput_setup us;
    memset(&us, 0, sizeof(us));
    us.id.bustype = BUS_VIRTUAL;
    us.id.vendor = 0x2717;
    us.id.product = 0xD14A;
    us.id.version = 2;
    snprintf(us.name, sizeof(us.name), "dijun_touch_wake_bridge");
#if defined(__GLIBC__)
    if (ioctl(fd, (unsigned long)UI_DEV_SETUP, &us) != 0 ||
        ioctl(fd, (unsigned long)UI_DEV_CREATE, 0UL) != 0) {
#else
    if (ioctl(fd, (int)(uint32_t)UI_DEV_SETUP, &us) != 0 ||
        ioctl(fd, (int)(uint32_t)UI_DEV_CREATE, 0UL) != 0) {
#endif
        close(fd);
        return -1;
    }
    return fd;
}

static int uinput_emit_key_cb(uint16_t key_code, void *user) {
    int ufd = *(int *)user;
    if (ufd < 0) return -1;
    struct input_event ev[4];
    memset(ev, 0, sizeof(ev));
    ev[0].type = EV_KEY; ev[0].code = key_code; ev[0].value = 1;
    ev[1].type = EV_SYN; ev[1].code = SYN_REPORT; ev[1].value = 0;
    ev[2].type = EV_KEY; ev[2].code = key_code; ev[2].value = 0;
    ev[3].type = EV_SYN; ev[3].code = SYN_REPORT; ev[3].value = 0;
    ssize_t wr = write(ufd, ev, sizeof(ev));
    return (wr == (ssize_t)sizeof(ev)) ? 0 : -1;
}

#ifdef DIJUN_TOUCH_GUARD_HOST_TEST
int dijun_touch_guard_main(int argc, char **argv) {
#else
int main(int argc, char **argv) {
#endif
    const char *vendor_dir = "/data/vendor/dijun";
    const char *tphost_dir_opt = getenv("DIJUN_TP_HOST_DIR");
    const char *sysfs_root = "/sys";
    const char *xm_dev = "/dev/xiaomi-touch";
    const char *input_dir_opt = NULL;
    const char *metrics_out = getenv("DIJUN_DAEMON_METRICS_OUT");
    int no_uinput = 0;
    int self_test = 0;
    int forward_wakeup_cli = -1;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--vendor-dir") == 0 && i + 1 < argc) {
            vendor_dir = argv[++i];
        } else if (strcmp(argv[i], "--tp-host-dir") == 0 && i + 1 < argc) {
            tphost_dir_opt = argv[++i];
        } else if (strcmp(argv[i], "--sysfs-root") == 0 && i + 1 < argc) {
            sysfs_root = argv[++i];
        } else if (strcmp(argv[i], "--xm-touch") == 0 && i + 1 < argc) {
            xm_dev = argv[++i];
        } else if (strcmp(argv[i], "--input-dir") == 0 && i + 1 < argc) {
            input_dir_opt = argv[++i];
        } else if (strcmp(argv[i], "--metrics-out") == 0 && i + 1 < argc) {
            metrics_out = argv[++i];
        } else if (strcmp(argv[i], "--forward-wakeup-uinput") == 0 && i + 1 < argc) {
            const char *fv = argv[++i];
            if (strcmp(fv, "0") == 0) forward_wakeup_cli = 0;
            else if (strcmp(fv, "1") == 0) forward_wakeup_cli = 1;
        } else if (strncmp(argv[i], "--forward-wakeup-uinput=", 24) == 0) {
            const char *fv = argv[i] + 24;
            if (strcmp(fv, "0") == 0) forward_wakeup_cli = 0;
            else if (strcmp(fv, "1") == 0) forward_wakeup_cli = 1;
        } else if (strcmp(argv[i], "--no-uinput") == 0) {
            no_uinput = 1;
        } else if (strcmp(argv[i], "--self-test") == 0) {
            self_test = 1;
        }
    }

    char derived_tphost[320];
    const char *tphost_dir = TOUCH_DEFAULT_TP_HOST_DIR;
    bool watch_tphost = true;
    if (tphost_dir_opt && tphost_dir_opt[0]) {
        tphost_dir = tphost_dir_opt;
    } else if (strcmp(vendor_dir, "/data/vendor/dijun") != 0) {
        char vp[256], vb[128];
        if (split_parent_base(vendor_dir, vp, sizeof(vp), vb, sizeof(vb))) {
            snprintf(derived_tphost, sizeof(derived_tphost), "%s/tp_host", vp);
            tphost_dir = derived_tphost;
        } else {
            watch_tphost = false;
        }
    }

    double cpu0_ms = touch_proc_cpu_ms();
    uint64_t loop_iters = 0ULL;

    touch_aod_ctx_t ctx;
    touch_aod_init(&ctx, vendor_dir, sysfs_root, xm_dev);
    (void)touch_aod_reload_policy(&ctx);
    if (forward_wakeup_cli >= 0) {
        ctx.policy.forward_wakeup_uinput = (uint8_t)forward_wakeup_cli;
    }

    if (self_test) {
        touch_aod_update_environment(&ctx, 1U, 4.5f, 0U, 1U);
        int r1 = touch_aod_handle_gesture_key(&ctx, TOUCH_KEY_WAKEUP, 1000ULL);
        touch_aod_update_environment(&ctx, 0U, 15.0f, 0U, 1U);
        int r2 = touch_aod_handle_gesture_key(&ctx, TOUCH_KEY_WAKEUP, 2000ULL);
        int r3 = touch_aod_is_valid_report_rate(300) && touch_aod_is_valid_report_rate(240) &&
                 !touch_aod_is_valid_report_rate(2);
        if (r1 == 1 && r2 == 0 && r3 == 1 && ctx.disp_state == AOD_DISP_SCREEN_ON) {
            printf("TOUCH_AOD_SELF_TEST_OK pocket_blocks=1 dt2w_ok=1 rate62_ok=1\n");
            return 0;
        }
        return 1;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sigterm;
    (void)sigaction(SIGINT, &sa, NULL);
    (void)sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    int ufd = (no_uinput || strcmp(sysfs_root, "/sys") != 0) ? -1 : setup_uinput_wakeup();
    ctx.key_hook = uinput_emit_key_cb;
    ctx.key_user = &ufd;

    touch_ino_set_t iset;
    touch_ino_init(&iset, ctx.vendor_dir, tphost_dir, watch_tphost);
    const char *vdir_clean = ctx.vendor_dir;
    const char *tpdir_clean = iset.tphost_dir[0] ? iset.tphost_dir : tphost_dir;

    int nlfd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_KOBJECT_UEVENT);
    if (nlfd >= 0) {
        int rcvbuf = 65536;
        (void)setsockopt(nlfd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
        struct sockaddr_nl nla;
        memset(&nla, 0, sizeof(nla));
        nla.nl_family = AF_NETLINK;
        nla.nl_groups = 1U;
        if (bind(nlfd, (struct sockaddr *)&nla, sizeof(nla)) != 0) {
            close(nlfd);
            nlfd = -1;
        }
    }

    int ev_fds[TOUCH_GUARD_MAX_EV_FDS];
    dev_t ev_devs[TOUCH_GUARD_MAX_EV_FDS];
    ino_t ev_inos[TOUCH_GUARD_MAX_EV_FDS];
    bool ev_is_touch[TOUCH_GUARD_MAX_EV_FDS];
    for (int i = 0; i < TOUCH_GUARD_MAX_EV_FDS; ++i) {
        ev_fds[i] = -1;
        ev_devs[i] = 0;
        ev_inos[i] = 0;
        ev_is_touch[i] = false;
    }
    int ev_cnt = 0;
    const char *in_dir = "/dev/input";
    char custom_in_dir[384];
    if (input_dir_opt && input_dir_opt[0]) {
        in_dir = input_dir_opt;
    } else if (strcmp(sysfs_root, "/sys") != 0) {
        char sp[256], sb[128];
        if (split_parent_base(sysfs_root, sp, sizeof(sp), sb, sizeof(sb))) {
            snprintf(custom_in_dir, sizeof(custom_in_dir), "%s/dev/input", sp);
        } else {
            snprintf(custom_in_dir, sizeof(custom_in_dir), "/dev/input");
        }
        in_dir = custom_in_dir;
    }
    ctx.evdev_touch_fds = rescan_input_evdevs(in_dir, ev_fds, ev_devs, ev_inos, ev_is_touch, &ev_cnt);

    uint64_t daemon_start_ms = mono_ms_now();
    int wired = read_sysfs_int(sysfs_root, "class/power_supply/usb/online", 0);
    int wless = read_sysfs_int(sysfs_root, "class/power_supply/wireless/online", 0);
    int bri_init = 0;
    uint8_t scr_init = query_screen_on_pwr_on(sysfs_root, &bri_init);
    touch_aod_update_environment(&ctx, ctx.prox_near, ctx.ambient_lux, scr_init, ctx.on_lockscreen);
    (void)reload_sensor_als_prox_file(&ctx, vdir_clean, scr_init);
    if (watch_tphost) {
        (void)reload_tp_feature_file(&ctx, tpdir_clean, daemon_start_ms);
    }
    if (bri_init > 0 && scr_init) {
        (void)touch_aod_coldboot_health_sync(&ctx, daemon_start_ms);
    }
    (void)touch_aod_sync_hw_modes_at(&ctx, wired, wless, daemon_start_ms);
    (void)touch_aod_write_state_snapshot(&ctx);

    while (!g_stop_flag) {
        loop_iters++;
        uint64_t now0 = mono_ms_now();

        /* DEF-02: Bounded coldboot touch health sync on first screen-on
         * plus at most one 2500ms idempotent re-check if no touch packet arrived yet.
         * Never polls once settled (returns to infinite poll(-1) deep-sleep wait). */
        int coldboot_wait_ms = -1;
        if (!ctx.first_touch_seen && ctx.coldboot_sync_attempts < 2U) {
            uint64_t up_ms = (now0 >= daemon_start_ms) ? (now0 - daemon_start_ms) : 0ULL;
            if (ctx.coldboot_sync_attempts == 0U) {
                int bri_chk = 0;
                uint8_t scr_chk = query_screen_on_pwr_on(sysfs_root, &bri_chk);
                if (bri_chk > 0 && scr_chk) {
                    ctx.evdev_touch_fds = rescan_input_evdevs(in_dir, ev_fds, ev_devs, ev_inos,
                                                              ev_is_touch, &ev_cnt);
                    touch_aod_update_environment(&ctx, ctx.prox_near, ctx.ambient_lux,
                                                 scr_chk, ctx.on_lockscreen);
                    (void)touch_aod_coldboot_health_sync(&ctx, now0);
                    (void)touch_aod_sync_hw_modes_at(&ctx, wired, wless, now0);
                    coldboot_wait_ms = 2500;
                } else if (up_ms < 30000ULL && !(ctx.policy.force_aod_off || !ctx.policy.aod_enabled)) {
                    coldboot_wait_ms = 1000;
                }
            } else if (ctx.coldboot_sync_attempts == 1U) {
                uint64_t since_on = (now0 >= ctx.first_screen_on_ms) ? (now0 - ctx.first_screen_on_ms) : 0ULL;
                if (since_on >= 2500ULL) {
                    int bri_chk = 0;
                    uint8_t scr_chk = query_screen_on_pwr_on(sysfs_root, &bri_chk);
                    if (bri_chk > 0 && scr_chk) {
                        ctx.evdev_touch_fds = rescan_input_evdevs(in_dir, ev_fds, ev_devs, ev_inos,
                                                                  ev_is_touch, &ev_cnt);
                        touch_aod_update_environment(&ctx, ctx.prox_near, ctx.ambient_lux,
                                                     scr_chk, ctx.on_lockscreen);
                        (void)touch_aod_coldboot_health_sync(&ctx, now0);
                    } else {
                        /* Panel already left PWR_ON; do not send DATA_MODE_62 while off or spin */
                        ctx.coldboot_sync_attempts = 2U;
                    }
                } else {
                    coldboot_wait_ms = (int)(2500ULL - since_on);
                }
            }
        }

        /* Exponential retry backoff (500ms -> 2s -> 5s); returns -1 once synced.
         * Refresh screen_on / charger sysfs right before retry so DATA_MODE_62 is never sent
         * on stale PWR_ON state (e.g. immediately after KEY_WAKEUP or screen-off transition). */
        int retry_ms = touch_aod_next_retry_timeout_ms(&ctx, now0);
        if (retry_ms == 0) {
            wired = read_sysfs_int(sysfs_root, "class/power_supply/usb/online", 0);
            wless = read_sysfs_int(sysfs_root, "class/power_supply/wireless/online", 0);
            int bri_rt = 0;
            uint8_t scr_rt = query_screen_on_pwr_on(sysfs_root, &bri_rt);
            touch_aod_update_environment(&ctx, ctx.prox_near, ctx.ambient_lux,
                                         scr_rt, ctx.on_lockscreen);
            (void)touch_aod_sync_hw_modes_at(&ctx, wired, wless, now0);
            retry_ms = touch_aod_next_retry_timeout_ms(&ctx, now0);
        }

        int timeout_ms = touch_aod_tick(&ctx, now0);
        if (coldboot_wait_ms > 0 && (timeout_ms < 0 || coldboot_wait_ms < timeout_ms)) {
            timeout_ms = coldboot_wait_ms;
        }
        if (retry_ms > 0 && (timeout_ms < 0 || retry_ms < timeout_ms)) {
            timeout_ms = retry_ms;
        }
        (void)touch_aod_write_state_snapshot(&ctx);

        struct pollfd pfds[TOUCH_GUARD_MAX_EV_FDS + 4];
        int ev_map[TOUCH_GUARD_MAX_EV_FDS];
        int nfds = 0;
        int ino_idx = -1;
        int nl_idx = -1;
        if (iset.fd >= 0) {
            ino_idx = nfds;
            pfds[nfds].fd = iset.fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
        if (nlfd >= 0) {
            nl_idx = nfds;
            pfds[nfds].fd = nlfd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
        int ev_base = nfds;
        int mapped_ev = 0;
        for (int i = 0; i < ev_cnt; ++i) {
            if (ev_fds[i] < 0) continue;
            ev_map[mapped_ev++] = i;
            pfds[nfds].fd = ev_fds[i];
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }

        if (nfds == 0) {
            (void)poll(NULL, 0, (timeout_ms > 0 && timeout_ms < 60000) ? timeout_ms : 60000);
            continue;
        }

        uint64_t deadline_ms = (timeout_ms > 0) ? (now0 + (uint64_t)timeout_ms) : 0ULL;
        for (;;) {
            if (g_stop_flag) break;
            int wait_ms = timeout_ms;
            if (timeout_ms > 0) {
                uint64_t cur_ms = mono_ms_now();
                if (cur_ms >= deadline_ms) break;
                wait_ms = (int)(deadline_ms - cur_ms);
            }
            for (int j = 0; j < nfds; ++j) pfds[j].revents = 0;
            int pr = poll(pfds, (nfds_t)nfds, wait_ms);
            if (pr <= 0) {
                break; /* 1Hz AOD tick / coldboot sync timeout or signal */
            }

            uint64_t now = mono_ms_now();
            unsigned int ino_flags = 0U;
            bool env_dirty = false;
            bool input_added = false;
            bool ev_handled = false;
            bool fd_changed = false;

            if (ino_idx >= 0 && pfds[ino_idx].revents != 0) {
                bool dead = ((pfds[ino_idx].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0);
                if ((pfds[ino_idx].revents & POLLIN) != 0) {
                    ino_flags = drain_touch_inotify(&iset, &dead);
                }
                if (dead) {
                    touch_ino_close(&iset);
                    fd_changed = true;
                }
            }

            if (nl_idx >= 0 && pfds[nl_idx].revents != 0) {
                /* On AF_NETLINK, ENOBUFS can surface as POLLERR without POLLIN; drain recv()
                 * first so transient overflow clears sk_err and triggers rescan without closing nlfd! */
                bool dead = ((pfds[nl_idx].revents & (POLLHUP | POLLNVAL)) != 0);
                if (!dead && (pfds[nl_idx].revents & (POLLIN | POLLERR)) != 0) {
                    env_dirty = drain_touch_uevent(nlfd, &dead, &input_added);
                }
                if (dead) {
                    close(nlfd);
                    nlfd = -1;
                    fd_changed = true;
                }
            }

            if (input_added) {
                ctx.evdev_touch_fds = rescan_input_evdevs(in_dir, ev_fds, ev_devs, ev_inos,
                                                          ev_is_touch, &ev_cnt);
                fd_changed = true;
            }

            for (int m = 0; m < mapped_ev; ++m) {
                short rev = pfds[ev_base + m].revents;
                if (rev == 0) continue;
                int slot = ev_map[m];
                int fd = ev_fds[slot];
                if (fd < 0) continue;
                if ((rev & (POLLERR | POLLHUP | POLLNVAL)) != 0 && (rev & POLLIN) == 0) {
                    close(fd);
                    ev_fds[slot] = -1;
                    ev_devs[slot] = 0;
                    ev_inos[slot] = 0;
                    if (ev_is_touch[slot] && ctx.evdev_touch_fds > 0U) ctx.evdev_touch_fds--;
                    ev_is_touch[slot] = false;
                    fd_changed = true;
                    continue;
                }
                struct input_event ev[16];
                for (int riter = 0; riter < 64; ++riter) {
                    ssize_t n = read(fd, ev, sizeof(ev));
                    if (n < 0) {
                        if (errno == EINTR) continue;
                        if (errno != EAGAIN && errno != EWOULDBLOCK) {
                            close(fd);
                            ev_fds[slot] = -1;
                            ev_devs[slot] = 0;
                            ev_inos[slot] = 0;
                            if (ev_is_touch[slot] && ctx.evdev_touch_fds > 0U) ctx.evdev_touch_fds--;
                            ev_is_touch[slot] = false;
                            fd_changed = true;
                        }
                        break;
                    }
                    if (n == 0) {
                        close(fd);
                        ev_fds[slot] = -1;
                        ev_devs[slot] = 0;
                        ev_inos[slot] = 0;
                        if (ev_is_touch[slot] && ctx.evdev_touch_fds > 0U) ctx.evdev_touch_fds--;
                        ev_is_touch[slot] = false;
                        fd_changed = true;
                        break;
                    }
                    if (n < (ssize_t)sizeof(struct input_event)) break;
                    size_t cnt = (size_t)n / sizeof(struct input_event);
                    for (size_t k = 0U; k < cnt; ++k) {
                        /* #09 single-consumer rule: ONLY handle KEY_WAKEUP (143) here;
                         * KEY_GOTO (354) single-tap AOD is consumed solely by dijun_smart_aod_daemon. */
                        if (ev[k].type == EV_KEY && ev[k].value == 1 &&
                            ev[k].code == TOUCH_KEY_WAKEUP) {
                            int bri_cur = 0;
                            uint8_t scr_on = query_screen_on_pwr_on(sysfs_root, &bri_cur);
                            touch_aod_update_environment(&ctx, ctx.prox_near, ctx.ambient_lux,
                                                         scr_on, ctx.on_lockscreen);
                            (void)touch_aod_handle_gesture_key(&ctx, ev[k].code, now);
                            ev_handled = true;
                        } else if ((ev[k].type == EV_KEY && ev[k].code == BTN_TOUCH && ev[k].value == 1) ||
                                   (ev[k].type == EV_ABS && ev[k].code == ABS_MT_TRACKING_ID && ev[k].value >= 0)) {
                            touch_aod_note_touch_activity(&ctx);
                            int bri_cur = 0;
                            uint8_t scr_on = query_screen_on_pwr_on(sysfs_root, &bri_cur);
                            if (scr_on) {
                                if (ctx.disp_state != AOD_DISP_SCREEN_ON) {
                                    env_dirty = true; /* Flush deferred DATA_MODE_62 on PWR_ON wake */
                                }
                                (void)touch_aod_notify_touch_boost(&ctx, now);
                            }
                        } else if (ev[k].type == EV_ABS &&
                                   (ev[k].code == ABS_MT_POSITION_X || ev[k].code == ABS_MT_POSITION_Y)) {
                            touch_aod_note_touch_activity(&ctx);
                        }
                    }
                }
            }

            bool state_dirty = (ino_flags != 0U) || env_dirty;
            if (state_dirty) {
                if ((ino_flags & TOUCH_INO_POLICY) != 0U) {
                    (void)touch_aod_reload_policy(&ctx);
                    if (forward_wakeup_cli >= 0) {
                        ctx.policy.forward_wakeup_uinput = (uint8_t)forward_wakeup_cli;
                    }
                }
                wired = read_sysfs_int(sysfs_root, "class/power_supply/usb/online", 0);
                wless = read_sysfs_int(sysfs_root, "class/power_supply/wireless/online", 0);
                int bri_cur = 0;
                uint8_t scr_on = query_screen_on_pwr_on(sysfs_root, &bri_cur);
                touch_aod_update_environment(&ctx, ctx.prox_near, ctx.ambient_lux,
                                             scr_on, ctx.on_lockscreen);
                if ((ino_flags & TOUCH_INO_SENSOR) != 0U) {
                    (void)reload_sensor_als_prox_file(&ctx, vdir_clean, scr_on);
                }
                if (watch_tphost && (ino_flags & TOUCH_INO_TPHOST) != 0U) {
                    (void)reload_tp_feature_file(&ctx, tpdir_clean, now);
                }
                if (bri_cur > 0 && scr_on && ctx.coldboot_sync_attempts == 0U) {
                    ctx.evdev_touch_fds = rescan_input_evdevs(in_dir, ev_fds, ev_devs, ev_inos,
                                                              ev_is_touch, &ev_cnt);
                    (void)touch_aod_coldboot_health_sync(&ctx, now);
                }
                if (env_dirty) {
                    ctx.hw_sync_next_retry_ms = 0ULL;
                }
                (void)touch_aod_sync_hw_modes_at(&ctx, wired, wless, now);
            }

            if (state_dirty || ev_handled || fd_changed) {
                break;
            }
            /* Ignored non-config inotify / non-power uevents drained -> zero sysfs/disk churn! */
        }
    }

    for (int i = 0; i < TOUCH_GUARD_MAX_EV_FDS; ++i) {
        if (ev_fds[i] >= 0) close(ev_fds[i]);
    }
    if (nlfd >= 0) close(nlfd);
    touch_ino_close(&iset);
    if (ufd >= 0) {
#if defined(__GLIBC__)
        (void)ioctl(ufd, (unsigned long)UI_DEV_DESTROY, 0UL);
#else
        (void)ioctl(ufd, (int)(uint32_t)UI_DEV_DESTROY, 0UL);
#endif
        close(ufd);
    }
    touch_write_metrics(metrics_out, loop_iters, touch_proc_cpu_ms() - cpu0_ms);
    return 0;
}
