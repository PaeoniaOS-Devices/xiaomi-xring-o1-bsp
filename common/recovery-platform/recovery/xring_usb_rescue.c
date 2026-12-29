/* SPDX-License-Identifier: Apache-2.0
 * xring_usb_rescue.c - `t=0s` USB ACM Rescue Shell + FunctionFS `512 MiB` Fastbootd
 */
#define _GNU_SOURCE
#include "xring_usb_rescue.h"
#include "xring_platform.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#if defined(__has_include)
#if __has_include(<linux/usb/functionfs.h>)
#include <linux/usb/functionfs.h>
#endif
#endif

#ifndef F_SETPIPE_SZ
#define F_SETPIPE_SZ 1031
#endif
#ifndef F_GETPIPE_SZ
#define F_GETPIPE_SZ 1032
#endif
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

#define XRING_FB_RX_DEFAULT_TIMEOUT_MS 30000U
#define XRING_FB_RX_MAX_CMD_BYTES      127U

enum {
    XRING_FB_RX_MSG_CMD        = 1U,
    XRING_FB_RX_MSG_DATA       = 2U,
    XRING_FB_RX_MSG_OVERFLOW   = 3U,
    XRING_FB_RX_MSG_DISCONNECT = 4U
};

typedef struct {
    uint64_t expect_bytes; /* 0 = arm 1 command packet; >0 = receive exact payload bytes */
    uint32_t max_packet;   /* 1024 / 512 / 64 / 8, or 0 = auto-detect */
    uint32_t flags;
} xring_fb_rx_req_t;

typedef struct {
    uint32_t kind;
    uint32_t len;
} xring_fb_rx_hdr_t;

static int read_small_text_file(const char *path, char *buf, size_t cap);

static uint64_t usb_monotonic_ms(void) {
    struct timespec ts = { 0, 0 };
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

int xring_usb_tune_rx_pipe(int pipe_wr_fd) {
    if (pipe_wr_fd < 0) return -1;
    static const int kPipeSizes[] = {
        4 * 1024 * 1024,
        2 * 1024 * 1024,
        1 * 1024 * 1024,
        512 * 1024
    };
    for (size_t i = 0; i < sizeof(kPipeSizes) / sizeof(kPipeSizes[0]); ++i) {
        if (fcntl(pipe_wr_fd, F_SETPIPE_SZ, kPipeSizes[i]) >= 0) {
            break;
        }
    }
    return fcntl(pipe_wr_fd, F_GETPIPE_SZ);
}

static void rec_usb_logf(const char *fmt, ...) {
    char body[256];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(body, sizeof(body), fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    char line[300];
    int ln = snprintf(line, sizeof(line), "[usb] %s\n", body);
    if (ln <= 0) return;
    int lfd = open("/tmp/recovery.log", O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (lfd >= 0) {
        ssize_t wr = write(lfd, line, (size_t)ln);
        (void)wr;
        close(lfd);
    }
    int kfd = open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
    if (kfd >= 0) {
        char kline[340];
        int kn = snprintf(kline, sizeof(kline), "<6>paeoniaos-recovery: %s", line);
        if (kn > 0) {
            ssize_t wr = write(kfd, kline, (size_t)kn);
            (void)wr;
        }
        close(kfd);
    }
}

static int mkdir_0755(const char *p) {
    if (mkdir(p, 0755) != 0 && errno != EEXIST) return -1;
    (void)chmod(p, 0755);
    return 0;
}

static int write_text_file(const char *path, const char *val) {
    int fd = open(path, O_WRONLY | O_TRUNC | O_CREAT | O_CLOEXEC, 0644);
    if (fd < 0) fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t len = strlen(val);
    ssize_t wr = write(fd, val, len);
    close(fd);
    return (wr == (ssize_t)len) ? 0 : -1;
}

static void stop_acm_supervisor(xring_usb_ctrl_t *usb) {
    if (!usb) return;
    if (usb->udc_watchdog_pid > 0) {
        (void)kill(-usb->udc_watchdog_pid, SIGTERM);
        (void)kill(usb->udc_watchdog_pid, SIGKILL);
        (void)waitpid(usb->udc_watchdog_pid, NULL, 0);
        usb->udc_watchdog_pid = -1;
    }
    if (usb->acm_shell_supervisor_pid > 0) {
        (void)kill(-usb->acm_shell_supervisor_pid, SIGTERM);
        (void)kill(usb->acm_shell_supervisor_pid, SIGKILL);
        (void)waitpid(usb->acm_shell_supervisor_pid, NULL, 0);
        usb->acm_shell_supervisor_pid = -1;
    }
}

static void reset_fb_rx_parser_state(xring_usb_ctrl_t *usb) {
    if (!usb) return;
    usb->fb_rx_hdr_got = 0U;
    usb->fb_rx_msg_kind = 0U;
    usb->fb_rx_msg_rem = 0U;
    usb->fb_rx_cmd_got = 0U;
    usb->fb_rx_cmd_overflow = 0;
    usb->fb_rx_cmd_buf[0] = '\0';
}

static void stop_ffs_rx_pump(xring_usb_ctrl_t *usb) {
    if (!usb) return;
    if (usb->ffs_rx_ctl_w >= 0) {
        close(usb->ffs_rx_ctl_w);
        usb->ffs_rx_ctl_w = -1;
    }
    if (usb->ffs_rx_pid > 0) {
        (void)kill(usb->ffs_rx_pid, SIGKILL);
        for (int r = 0; r < 40; ++r) {
            if (waitpid(usb->ffs_rx_pid, NULL, WNOHANG) == usb->ffs_rx_pid) break;
            struct timespec ts = { 0, 5 * 1000 * 1000L };
            nanosleep(&ts, NULL);
        }
        usb->ffs_rx_pid = -1;
    }
    if (usb->ffs_rx_pipe_r >= 0) {
        close(usb->ffs_rx_pipe_r);
        usb->ffs_rx_pipe_r = -1;
    }
    usb->fb_rx_framed = 0;
    reset_fb_rx_parser_state(usb);
}

void xring_usb_stop_ffs_rx_pump(xring_usb_ctrl_t *usb) {
    stop_ffs_rx_pump(usb);
}

size_t xring_usb_calc_rx_read_len(size_t remaining, size_t chunk_cap, uint32_t max_packet) {
    if (remaining == 0U || chunk_cap == 0U) return 0U;
    size_t mp = (size_t)max_packet;
    if (mp > 1U && chunk_cap >= mp) {
        chunk_cap = (chunk_cap / mp) * mp;
    }
    if (remaining >= chunk_cap) {
        return chunk_cap;
    }
    /* Round up only to active wMaxPacketSize so DWC3 OUT requests stay aligned without
     * ever waiting for a missing ZLP when remaining is already a multiple of max_packet. */
    if (mp > 1U) {
        size_t mod = remaining % mp;
        if (mod != 0U) {
            size_t up = remaining + (mp - mod);
            if (up <= chunk_cap) return up;
        }
    }
    return remaining;
}

uint32_t xring_usb_detect_ep_maxpacket(int ep_fd, const char *sys_root) {
#ifdef FUNCTIONFS_ENDPOINT_DESC
    if (ep_fd >= 0) {
        struct usb_endpoint_descriptor ep_desc;
        memset(&ep_desc, 0, sizeof(ep_desc));
        if (ioctl(ep_fd, FUNCTIONFS_ENDPOINT_DESC, &ep_desc) == 0) {
            uint8_t b[2];
            memcpy(b, &ep_desc.wMaxPacketSize, 2U);
            uint16_t raw_mps = (uint16_t)((uint16_t)b[0] | ((uint16_t)b[1] << 8));
            uint32_t mps = (uint32_t)(raw_mps & 0x07FFU);
            if (mps == 1024U || mps == 512U || mps == 64U || mps == 8U) {
                return mps;
            }
        }
    }
#else
    (void)ep_fd;
#endif
    if (sys_root && sys_root[0]) {
        char sp_path[384], sp_val[64];
        snprintf(sp_path, sizeof(sp_path), "%s/class/udc/%s/current_speed",
                 sys_root, XRING_UDC_NAME);
        if (read_small_text_file(sp_path, sp_val, sizeof(sp_val)) > 0) {
            if (strncmp(sp_val, "super-speed", 11U) == 0) return 1024U;
            if (strncmp(sp_val, "high-speed", 10U) == 0)  return 512U;
            if (strncmp(sp_val, "full-speed", 10U) == 0)  return 64U;
            if (strncmp(sp_val, "low-speed", 9U) == 0)    return 8U;
        }
    }
    return 0U;
}

int xring_usb_fastboot_rx_download_stream(xring_usb_ep_read_fn_t read_fn,
                                          void *read_ctx,
                                          uint8_t *buf,
                                          size_t chunk_cap,
                                          uint64_t expect_bytes,
                                          uint32_t max_packet,
                                          xring_usb_rx_emit_fn_t emit_fn,
                                          void *emit_ctx,
                                          int is_eof_stream) {
    if (!read_fn || !buf || chunk_cap == 0U || !emit_fn) return -1;
    uint64_t remaining = expect_bytes;
    size_t cur_chunk = chunk_cap;

    while (remaining > 0ULL) {
        size_t rem_sz = (remaining > (uint64_t)cur_chunk) ? cur_chunk : (size_t)remaining;
        size_t ask = xring_usb_calc_rx_read_len(rem_sz, cur_chunk, max_packet);
        if (ask == 0U || ask > chunk_cap) return -1;

        errno = 0;
        ssize_t r = read_fn(read_ctx, buf, ask);
        if (r < 0) {
            if (errno == ENOMEM && cur_chunk > 16384U) {
                cur_chunk = (cur_chunk > 65536U) ? 65536U : 16384U;
                continue;
            }
            if (errno == EINTR || errno == EAGAIN) {
                struct timespec ts = { 0, 2 * 1000 * 1000L };
                nanosleep(&ts, NULL);
                continue;
            }
            if (errno == EOVERFLOW) {
                return -2;
            }
            return -3;
        }
        if (r == 0) {
            if (is_eof_stream) {
                return -3;
            }
            /* Real FunctionFS ep_out returns 0 on a zero-length USB packet (ZLP). */
            struct timespec ts = { 0, 1 * 1000 * 1000L };
            nanosleep(&ts, NULL);
            continue;
        }
        if ((uint64_t)r > remaining) {
            return -2;
        }
        if (emit_fn(emit_ctx, buf, (size_t)r) != 0) {
            return -1;
        }
        remaining -= (uint64_t)r;
    }
    return 0;
}

static int fb_write_pipe_msg(int fd, uint32_t kind, const uint8_t *payload, uint32_t len) {
    uint32_t eff_len = payload ? len : 0U;
    xring_fb_rx_hdr_t hdr;
    hdr.kind = kind;
    hdr.len = eff_len;
    const uint8_t *hptr = (const uint8_t *)&hdr;
    size_t hrem = sizeof(hdr);
    const uint8_t *pptr = payload;
    size_t prem = (size_t)eff_len;

    while (hrem > 0U || prem > 0U) {
        struct iovec iov[2];
        int iovcnt = 0;
        if (hrem > 0U) {
            iov[iovcnt].iov_base = (void *)hptr;
            iov[iovcnt].iov_len = hrem;
            iovcnt++;
        }
        if (prem > 0U) {
            iov[iovcnt].iov_base = (void *)pptr;
            iov[iovcnt].iov_len = prem;
            iovcnt++;
        }
        ssize_t w = writev(fd, iov, iovcnt);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (w == 0) return -1;
        size_t adv = (size_t)w;
        if (hrem > 0U) {
            size_t take = (adv < hrem) ? adv : hrem;
            hptr += take;
            hrem -= take;
            adv -= take;
        }
        if (adv > 0U && prem > 0U) {
            pptr += adv;
            prem -= adv;
        }
    }
    return 0;
}

static int fb_pipe_emit_data_cb(void *ctx, const uint8_t *data, size_t len) {
    int pipe_w = *(const int *)ctx;
    return fb_write_pipe_msg(pipe_w, XRING_FB_RX_MSG_DATA, data, (uint32_t)len);
}

typedef struct {
    int ep_fd;
    int is_sock;
    int is_fifo;
} ep_read_ctx_t;

static ssize_t ep_fd_read_cb(void *ctx, uint8_t *buf, size_t ask) {
    ep_read_ctx_t *rc = (ep_read_ctx_t *)ctx;
    ssize_t r;
    if (rc->is_sock) {
        r = recv(rc->ep_fd, buf, ask, MSG_TRUNC);
        if (r > (ssize_t)ask) {
            errno = EOVERFLOW;
            return -1;
        }
    } else {
        r = read(rc->ep_fd, buf, ask);
    }
    if (r == 0 && (rc->is_sock || rc->is_fifo)) {
#ifdef POLLRDHUP
        struct pollfd p = { rc->ep_fd, (short)(POLLIN | POLLRDHUP), 0 };
        if (poll(&p, 1U, 0) > 0 && (p.revents & (POLLHUP | POLLERR | POLLRDHUP))) {
            errno = ECONNRESET;
            return -1;
        }
#else
        struct pollfd p = { rc->ep_fd, POLLIN, 0 };
        if (poll(&p, 1U, 0) > 0 && (p.revents & (POLLHUP | POLLERR))) {
            errno = ECONNRESET;
            return -1;
        }
#endif
    }
    return r;
}

static int ep_out_is_dead_peer(int ep_fd) {
    if (ep_fd < 0) return 1;
    struct stat st;
    if (fstat(ep_fd, &st) != 0) return 1;
    if (!S_ISSOCK(st.st_mode) && !S_ISFIFO(st.st_mode)) {
        return 0; /* Real FunctionFS endpoints are S_IFREG and support cable replug */
    }
#ifdef POLLRDHUP
    struct pollfd p = { ep_fd, (short)(POLLIN | POLLRDHUP), 0 };
    if (poll(&p, 1U, 0) > 0 &&
        (p.revents & (POLLHUP | POLLERR | POLLNVAL | POLLRDHUP)) &&
        !(p.revents & POLLIN)) {
        return 1;
    }
#else
    struct pollfd p = { ep_fd, POLLIN, 0 };
    if (poll(&p, 1U, 0) > 0 &&
        (p.revents & (POLLHUP | POLLERR | POLLNVAL)) &&
        !(p.revents & POLLIN)) {
        return 1;
    }
#endif
    return 0;
}

static int fb_send_rx_ctl(xring_usb_ctrl_t *usb, uint64_t expect_bytes, uint32_t max_packet) {
    if (!usb || usb->ffs_rx_ctl_w < 0) return -1;
    xring_fb_rx_req_t req;
    req.expect_bytes = expect_bytes;
    req.max_packet = max_packet;
    req.flags = 0U;
    for (int tries = 0; tries < 6; ++tries) {
        ssize_t w = send(usb->ffs_rx_ctl_w, &req, sizeof(req), MSG_NOSIGNAL | MSG_DONTWAIT);
        if (w == (ssize_t)sizeof(req)) return 0;
        if (w < 0 && errno == EINTR) {
            tries--;
            continue;
        }
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) && tries < 5) {
            struct pollfd p = { usb->ffs_rx_ctl_w, POLLOUT, 0 };
            if (poll(&p, 1U, 20) > 0 && (p.revents & POLLOUT)) continue;
        }
        return -1;
    }
    return -1;
}

static void fb_rearm_cmd_pump(xring_usb_ctrl_t *usb) {
    if (!usb) return;
    if (fb_send_rx_ctl(usb, 0ULL, usb->fb_max_packet_override) == 0) {
        return;
    }
    if (usb->ffs_ep_out >= 0 && !ep_out_is_dead_peer(usb->ffs_ep_out)) {
        (void)xring_usb_start_fastboot_rx_pump(usb);
    } else {
        stop_ffs_rx_pump(usb);
    }
}

static void fb_restart_or_stop_pump(xring_usb_ctrl_t *usb) {
    if (!usb) return;
    if (usb->ffs_ep_out >= 0 && !ep_out_is_dead_peer(usb->ffs_ep_out)) {
        (void)xring_usb_start_fastboot_rx_pump(usb);
    } else {
        stop_ffs_rx_pump(usb);
    }
}

static uint8_t *alloc_pump_buf_mmap(size_t *out_sz, size_t *out_mapped) {
    static const size_t kSizes[] = { 256U * 1024U, 64U * 1024U, 16U * 1024U };
    for (size_t i = 0U; i < sizeof(kSizes) / sizeof(kSizes[0]); ++i) {
        void *p = mmap(NULL, kSizes[i], PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p != MAP_FAILED) {
            *out_sz = kSizes[i];
            *out_mapped = kSizes[i];
            return (uint8_t *)p;
        }
    }
    *out_sz = 0U;
    *out_mapped = 0U;
    return NULL;
}

int xring_usb_start_fastboot_rx_pump(xring_usb_ctrl_t *usb) {
    /* Length-framed killable FunctionFS OUT pump for Fastbootd:
     * Issues read(ep_out, buf, calc_len(remaining, 256 KiB, max_packet)) strictly
     * per parent ctl request so `<512 MiB` RAW downloads with `%1024==0` / `%512==0`
     * terminate immediately upon reaching declared length WITHOUT waiting for ZLP. */
    if (!usb || usb->ffs_ep_out < 0) return -1;
    stop_ffs_rx_pump(usb);

    int pfd[2] = { -1, -1 };
    if (pipe(pfd) != 0) return -1;
    (void)fcntl(pfd[0], F_SETFD, FD_CLOEXEC);
    (void)fcntl(pfd[1], F_SETFD, FD_CLOEXEC);
    (void)xring_usb_tune_rx_pipe(pfd[1]);
    int fl = fcntl(pfd[0], F_GETFL, 0);
    if (fl >= 0) (void)fcntl(pfd[0], F_SETFL, fl | O_NONBLOCK);

    int ctl[2] = { -1, -1 };
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, ctl) != 0) {
        close(pfd[0]);
        close(pfd[1]);
        return -1;
    }

    char sys_root_copy[256];
    snprintf(sys_root_copy, sizeof(sys_root_copy), "%s", usb->sys_root);
    int ep_fd = usb->ffs_ep_out;

    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        close(ctl[0]);
        close(ctl[1]);
        return -1;
    }
    if (pid == 0) {
        (void)signal(SIGPIPE, SIG_IGN);
        close(pfd[0]);
        close(ctl[1]);
        if (usb->ffs_ep_in >= 0 && usb->ffs_ep_in != ep_fd) close(usb->ffs_ep_in);
        if (usb->ffs_ep0 >= 0 && usb->ffs_ep0 != ep_fd) close(usb->ffs_ep0);

        size_t chunk_sz = 0U;
        size_t mapped_sz = 0U;
        uint8_t fallback_buf[16384];
        uint8_t *mmap_buf = alloc_pump_buf_mmap(&chunk_sz, &mapped_sz);
        uint8_t *buf = mmap_buf ? mmap_buf : fallback_buf;
        if (!mmap_buf) chunk_sz = sizeof(fallback_buf);

        struct stat ep_st;
        ep_read_ctx_t rctx = { ep_fd, 0, 0 };
        if (fstat(ep_fd, &ep_st) == 0) {
            rctx.is_sock = S_ISSOCK(ep_st.st_mode) ? 1 : 0;
            rctx.is_fifo = S_ISFIFO(ep_st.st_mode) ? 1 : 0;
        }

        for (;;) {
            xring_fb_rx_req_t req;
            ssize_t cr = recv(ctl[0], &req, sizeof(req), 0);
            if (cr < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (cr != (ssize_t)sizeof(req)) {
                break;
            }

            if (req.expect_bytes == 0ULL) {
                /* Bound command read to 1 active USB max-packet (1024 SS / 512 HS / 128 FS)
                 * so an exact-multiple oversized command completes immediately without ZLP. */
                uint32_t cmps = req.max_packet;
                if (cmps == 0U && !rctx.is_sock && !rctx.is_fifo) {
                    cmps = xring_usb_detect_ep_maxpacket(ep_fd, sys_root_copy);
                }
                size_t cmd_ask = 1024U;
                if (cmps >= 512U) {
                    cmd_ask = (size_t)cmps;
                } else if (cmps == 64U || cmps == 8U) {
                    cmd_ask = 128U;
                }
                if (cmd_ask > chunk_sz) cmd_ask = chunk_sz;
                for (;;) {
                    errno = 0;
                    ssize_t r = ep_fd_read_cb(&rctx, buf, cmd_ask);
                    if (r < 0) {
                        if (errno == EINTR || errno == EAGAIN) {
                            struct timespec ts = { 0, 5 * 1000 * 1000L };
                            nanosleep(&ts, NULL);
                            continue;
                        }
                        if (errno == EOVERFLOW) {
                            uint8_t over_cmd[XRING_FB_RX_MAX_CMD_BYTES + 1U];
                            memset(over_cmd, 'X', sizeof(over_cmd));
                            if (fb_write_pipe_msg(pfd[1], XRING_FB_RX_MSG_CMD,
                                                  over_cmd, (uint32_t)sizeof(over_cmd)) != 0) {
                                goto child_exit;
                            }
                            break;
                        }
                        if (errno == ECONNRESET && (rctx.is_sock || rctx.is_fifo)) {
                            goto child_exit;
                        }
                        if (errno == ESHUTDOWN || errno == ENODEV ||
                            errno == EPIPE || errno == ECONNRESET) {
                            struct timespec ts = { 0, 20 * 1000 * 1000L };
                            nanosleep(&ts, NULL);
                            continue;
                        }
                        goto child_exit;
                    }
                    if (r == 0) {
                        /* Ignore harmless trailing ZLP while idle in command phase */
                        struct timespec ts = { 0, 2 * 1000 * 1000L };
                        nanosleep(&ts, NULL);
                        continue;
                    }
                    if (fb_write_pipe_msg(pfd[1], XRING_FB_RX_MSG_CMD, buf, (uint32_t)r) != 0) {
                        goto child_exit;
                    }
                    break;
                }
            } else {
                uint32_t mps = req.max_packet;
                if (mps == 0U && !rctx.is_sock && !rctx.is_fifo) {
                    mps = xring_usb_detect_ep_maxpacket(ep_fd, sys_root_copy);
                }
                int drc = xring_usb_fastboot_rx_download_stream(
                    ep_fd_read_cb, &rctx, buf, chunk_sz,
                    req.expect_bytes, mps,
                    fb_pipe_emit_data_cb, &pfd[1], 0);
                if (drc == -1) {
                    goto child_exit;
                }
                if (drc == -2) {
                    if (fb_write_pipe_msg(pfd[1], XRING_FB_RX_MSG_OVERFLOW, NULL, 0U) != 0) {
                        goto child_exit;
                    }
                } else if (drc == -3) {
                    if (fb_write_pipe_msg(pfd[1], XRING_FB_RX_MSG_DISCONNECT, NULL, 0U) != 0) {
                        goto child_exit;
                    }
                    if (rctx.is_sock || rctx.is_fifo) {
                        goto child_exit;
                    }
                }
            }
        }

child_exit:
        if (mmap_buf && mapped_sz > 0U) (void)munmap(mmap_buf, mapped_sz);
        close(ctl[0]);
        close(pfd[1]);
        _exit(0);
    }

    close(pfd[1]);
    close(ctl[0]);
    usb->ffs_rx_pipe_r = pfd[0];
    usb->ffs_rx_ctl_w = ctl[1];
    usb->ffs_rx_pid = pid;
    usb->fb_rx_framed = 1;
    reset_fb_rx_parser_state(usb);

    if (fb_send_rx_ctl(usb, 0ULL, usb->fb_max_packet_override) != 0) {
        stop_ffs_rx_pump(usb);
        return -1;
    }
    return 0;
}

static void start_ffs_rx_pump(xring_usb_ctrl_t *usb) {
    /* Linux FunctionFS ep1..epN files do not implement ->poll() and block inside
     * wait_for_completion_interruptible() even with O_NONBLOCK. Pump ep_out in a
     * dedicated killable child feeding an O_NONBLOCK pipe so PID 1 UI NEVER stalls. */
    if (!usb || usb->ffs_ep_out < 0) return;
    stop_ffs_rx_pump(usb);
    int pfd[2] = { -1, -1 };
    if (pipe(pfd) != 0) return;
    (void)fcntl(pfd[0], F_SETFD, FD_CLOEXEC);
    (void)fcntl(pfd[1], F_SETFD, FD_CLOEXEC);
    (void)xring_usb_tune_rx_pipe(pfd[1]);
    int fl = fcntl(pfd[0], F_GETFL, 0);
    if (fl >= 0) (void)fcntl(pfd[0], F_SETFL, fl | O_NONBLOCK);

    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return;
    }
    if (pid == 0) {
        (void)signal(SIGPIPE, SIG_IGN);
        close(pfd[0]);
        int ep_fd = usb->ffs_ep_out;
        if (usb->ffs_ep_in >= 0 && usb->ffs_ep_in != ep_fd) close(usb->ffs_ep_in);
        if (usb->ffs_ep0 >= 0 && usb->ffs_ep0 != ep_fd) close(usb->ffs_ep0);
        size_t chunk_sz = 0U;
        size_t mapped_sz = 0U;
        uint8_t fallback_buf[16384];
        uint8_t *mmap_buf = alloc_pump_buf_mmap(&chunk_sz, &mapped_sz);
        uint8_t *buf = mmap_buf ? mmap_buf : fallback_buf;
        if (!mmap_buf) chunk_sz = sizeof(fallback_buf);

        for (;;) {
            ssize_t r = read(ep_fd, buf, chunk_sz);
            if (r < 0) {
                if (errno == ENOMEM && chunk_sz > 16384U) {
                    chunk_sz = (chunk_sz > 65536U) ? 65536U : 16384U;
                    continue;
                }
                if (errno == EINTR || errno == EAGAIN) {
                    struct timespec ts = { 0, 5 * 1000 * 1000L };
                    nanosleep(&ts, NULL);
                    continue;
                }
                if (errno == ESHUTDOWN || errno == ENODEV || errno == EPIPE) {
                    struct timespec ts = { 0, 20 * 1000 * 1000L };
                    nanosleep(&ts, NULL);
                    continue;
                }
                break;
            }
            if (r == 0) {
                struct timespec ts = { 0, 10 * 1000 * 1000L };
                nanosleep(&ts, NULL);
                continue;
            }
            size_t off = 0;
            while (off < (size_t)r) {
                ssize_t w = write(pfd[1], buf + off, (size_t)r - off);
                if (w <= 0) {
                    if (w < 0 && errno == EINTR) continue;
                    if (mmap_buf && mapped_sz > 0U) (void)munmap(mmap_buf, mapped_sz);
                    close(pfd[1]);
                    _exit(0);
                }
                off += (size_t)w;
            }
        }
        if (mmap_buf && mapped_sz > 0U) (void)munmap(mmap_buf, mapped_sz);
        close(pfd[1]);
        _exit(0);
    }
    close(pfd[1]);
    usb->ffs_rx_pipe_r = pfd[0];
    usb->ffs_rx_pid = pid;
}

static void close_ffs_endpoints(xring_usb_ctrl_t *usb) {
    if (!usb) return;
    stop_ffs_rx_pump(usb);
    if (usb->ffs_ep_in >= 0)  { close(usb->ffs_ep_in);  usb->ffs_ep_in = -1; }
    if (usb->ffs_ep_out >= 0) { close(usb->ffs_ep_out); usb->ffs_ep_out = -1; }
    if (usb->ffs_ep0 >= 0)    { close(usb->ffs_ep0);    usb->ffs_ep0 = -1; }
    free(usb->hdc_rx_buf);
    usb->hdc_rx_buf = NULL;
    usb->hdc_rx_buf_cap = 0U;
    usb->hdc_rx_hdr_got = 0U;
    usb->hdc_rx_pay_got = 0U;
    memset(&usb->hdc_rx_cur_hdr, 0, sizeof(usb->hdc_rx_cur_hdr));
}

static int read_small_text_file(const char *path, char *buf, size_t cap) {
    if (!buf || cap == 0U) return -1;
    buf[0] = '\0';
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t r = read(fd, buf, cap - 1U);
    close(fd);
    if (r < 0) return -1;
    buf[r] = '\0';
    return (int)r;
}

static void stop_hdcd_daemon(xring_usb_ctrl_t *usb) {
    if (!usb) return;
    if (usb->hdcd_pid > 0) {
        (void)kill(usb->hdcd_pid, SIGTERM);
        for (int i = 0; i < 10; ++i) {
            if (waitpid(usb->hdcd_pid, NULL, WNOHANG) == usb->hdcd_pid) {
                usb->hdcd_pid = -1;
                break;
            }
            struct timespec ts = { 0, 20 * 1000 * 1000L };
            nanosleep(&ts, NULL);
        }
        if (usb->hdcd_pid > 0) {
            (void)kill(usb->hdcd_pid, SIGKILL);
            (void)waitpid(usb->hdcd_pid, NULL, 0);
            usb->hdcd_pid = -1;
        }
    }
    if (usb->dev_dir[0]) {
        char ffs_mnt[560];
        snprintf(ffs_mnt, sizeof(ffs_mnt), "%s/usb-ffs/hdc", usb->dev_dir);
        (void)umount2(ffs_mnt, MNT_DETACH);
    }
    usb->composite_hdc_active = 0;
}

static void teardown_stale_stage1_gadget(const char *gdir, const char *gname) {
    /* When Stage-1 `hmos-probe` pivots into Recovery in the same kernel, its
     * `/config/usb_gadget/dijun/functions/acm.usb0` still holds u_serial port 0
     * (`/dev/ttyGS0`). Unlinking & removing the stale `dijun` gadget cleanly
     * releases port 0 (and `resolve_acm_tty_path` also reads `port_num` dynamically). */
    char base[640], p[768];
    if (snprintf(base, sizeof(base), "%s/%s", gdir, gname) >= (int)sizeof(base)) return;

    static const char *const kCfgs[] = { "configs/b.1", "configs/c.1" };
    static const char *const kLinks[] = { "f1", "f2", "acm.usb0", "acm.gs0", "ffs.hdc", "ffs.dijunhdc" };
    for (size_t ci = 0; ci < sizeof(kCfgs) / sizeof(kCfgs[0]); ++ci) {
        for (size_t li = 0; li < sizeof(kLinks) / sizeof(kLinks[0]); ++li) {
            if (snprintf(p, sizeof(p), "%s/%s/%s", base, kCfgs[ci], kLinks[li]) < (int)sizeof(p)) {
                (void)unlink(p);
            }
        }
        if (snprintf(p, sizeof(p), "%s/%s/strings/0x409", base, kCfgs[ci]) < (int)sizeof(p)) (void)rmdir(p);
        if (snprintf(p, sizeof(p), "%s/%s", base, kCfgs[ci]) < (int)sizeof(p)) (void)rmdir(p);
    }
    static const char *const kFuncs[] = { "functions/acm.usb0", "functions/acm.gs0", "functions/ffs.hdc", "functions/ffs.dijunhdc" };
    for (size_t fi = 0; fi < sizeof(kFuncs) / sizeof(kFuncs[0]); ++fi) {
        if (snprintf(p, sizeof(p), "%s/%s", base, kFuncs[fi]) < (int)sizeof(p)) (void)rmdir(p);
    }
    if (snprintf(p, sizeof(p), "%s/strings/0x409", base) < (int)sizeof(p)) (void)rmdir(p);
    (void)rmdir(base);
}

static void unbind_all_gadgets(const char *configfs_root) {
    char gdir[512];
    snprintf(gdir, sizeof(gdir), "%s/usb_gadget", configfs_root);
    DIR *d = opendir(gdir);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        char udc_p[640];
        int n = snprintf(udc_p, sizeof(udc_p), "%s/%s/UDC", gdir, de->d_name);
        if (n > 0 && (size_t)n < sizeof(udc_p)) {
            (void)write_text_file(udc_p, "\n");
        }
        if (strcmp(de->d_name, "dijun") == 0) {
            teardown_stale_stage1_gadget(gdir, de->d_name);
        }
    }
    closedir(d);
}

static void nudge_xring_force_role_device(const char *sys_root, unsigned pass) {
    static const char *const kDirs[] = {
        "devices/platform/soc/e1ac0000.xr_usb",
        "bus/platform/devices/e1ac0000.xr_usb",
        "devices/platform/soc/e1890000.xr_usb"
    };
    for (size_t i = 0; i < sizeof(kDirs) / sizeof(kDirs[0]); ++i) {
        char role_p[560], dyn_p[560];
        snprintf(role_p, sizeof(role_p), "%s/%s/force_role", sys_root, kDirs[i]);
        if (access(role_p, F_OK) != 0) continue;
        if (pass >= 2U) {
            snprintf(dyn_p, sizeof(dyn_p), "%s/%s/dynamic_mode", sys_root, kDirs[i]);
            if (access(dyn_p, F_OK) == 0) {
                (void)write_text_file(dyn_p, "0\n");
                (void)write_text_file(dyn_p, "1\n");
            }
        }
        (void)write_text_file(role_p, "2\n");
        return;
    }
}

static int is_udc_not_attached(const char *sys_root) {
    char st_p[560], buf[64];
    snprintf(st_p, sizeof(st_p), "%s/class/udc/%s/state", sys_root, XRING_UDC_NAME);
    if (read_small_text_file(st_p, buf, sizeof(buf)) <= 0) return 0;
    return strncmp(buf, "not attached", 12U) == 0;
}

static int is_xring_udc_present(const char *sys_root) {
    char p[560];
    snprintf(p, sizeof(p), "%s/class/udc/%s", sys_root, XRING_UDC_NAME);
    return access(p, F_OK) == 0;
}

static int is_g1_udc_bound(const char *configfs_root) {
    char udc_p[560], buf[128];
    snprintf(udc_p, sizeof(udc_p), "%s/usb_gadget/g1/UDC", configfs_root);
    if (read_small_text_file(udc_p, buf, sizeof(buf)) <= 0) return 0;
    return strstr(buf, XRING_UDC_NAME) != NULL;
}

/* Write UDC in a bounded 3-second child so an early DWC3/PHY stall never blocks recovery. */
static int bind_g1_udc_bounded(const char *configfs_root, const char *sys_root, unsigned pass) {
    nudge_xring_force_role_device(sys_root, pass);
    if (!is_xring_udc_present(sys_root)) {
        return -ENODEV;
    }

    char udc_p[560];
    snprintf(udc_p, sizeof(udc_p), "%s/usb_gadget/g1/UDC", configfs_root);

    pid_t pid = fork();
    if (pid < 0) return -errno;
    if (pid == 0) {
        int rc = write_text_file(udc_p, XRING_UDC_NAME "\n");
        _exit(rc == 0 ? 0 : 1);
    }

    for (int waited = 0; waited < 3000; waited += 25) {
        int st = 0;
        pid_t w = waitpid(pid, &st, WNOHANG);
        if (w == pid) {
            if (WIFEXITED(st) && WEXITSTATUS(st) == 0 && is_g1_udc_bound(configfs_root)) {
                return 0;
            }
            return -EIO;
        }
        struct timespec ts = { 0, 25 * 1000 * 1000L };
        nanosleep(&ts, NULL);
    }

    (void)kill(pid, SIGKILL);
    for (int r = 0; r < 4; ++r) {
        if (waitpid(pid, NULL, WNOHANG) == pid) break;
        struct timespec ts = { 0, 5 * 1000 * 1000L };
        nanosleep(&ts, NULL);
    }
    return -ETIMEDOUT;
}

static int setup_gadget_common_skeleton(const xring_usb_ctrl_t *usb,
                                        const char *id_vendor,
                                        const char *id_product,
                                        const char *dev_class,
                                        const char *cfg_name) {
    (void)mkdir_0755(usb->configfs_root);
    (void)mount("configfs", usb->configfs_root, "configfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, "");

    /* Unbind ALL existing gadgets (e.g. stale Stage-1 dijun or g1) before touching g1 */
    unbind_all_gadgets(usb->configfs_root);

    char g1[512], s409[512], c_b1[512], c_c1[512], cs409[512], funcs[512], p[560];
    snprintf(g1,    sizeof(g1),    "%s/usb_gadget/g1", usb->configfs_root);
    snprintf(s409,  sizeof(s409),  "%s/strings/0x409", g1);
    snprintf(c_b1,  sizeof(c_b1),  "%s/configs/b.1", g1);
    snprintf(c_c1,  sizeof(c_c1),  "%s/configs/c.1", g1);
    snprintf(cs409, sizeof(cs409), "%s/strings/0x409", c_b1);
    snprintf(funcs, sizeof(funcs), "%s/functions", g1);

    if (mkdir_0755(g1) != 0) return -1;
    (void)mkdir_0755(s409);
    (void)mkdir_0755(c_b1);
    (void)mkdir_0755(cs409);
    (void)mkdir_0755(funcs);

    snprintf(p, sizeof(p), "%s/UDC", g1);
    (void)write_text_file(p, "\n");

    static const char *const kStaleLinks[] = {
        "acm.gs0", "acm.usb0", "ffs.fastboot", "ffs.hdc", "f1", "f2"
    };
    for (size_t i = 0; i < sizeof(kStaleLinks) / sizeof(kStaleLinks[0]); ++i) {
        snprintf(p, sizeof(p), "%s/%s", c_b1, kStaleLinks[i]);
        (void)unlink(p);
        snprintf(p, sizeof(p), "%s/%s", c_c1, kStaleLinks[i]);
        (void)unlink(p);
    }

    snprintf(p, sizeof(p), "%s/idVendor", g1);        (void)write_text_file(p, id_vendor);
    snprintf(p, sizeof(p), "%s/idProduct", g1);       (void)write_text_file(p, id_product);
    snprintf(p, sizeof(p), "%s/bcdDevice", g1);       (void)write_text_file(p, "0x0100\n");
    snprintf(p, sizeof(p), "%s/bcdUSB", g1);          (void)write_text_file(p, "0x0320\n");
    snprintf(p, sizeof(p), "%s/bDeviceClass", g1);    (void)write_text_file(p, dev_class);
    snprintf(p, sizeof(p), "%s/bDeviceSubClass", g1); (void)write_text_file(p, "0x00\n");
    snprintf(p, sizeof(p), "%s/bDeviceProtocol", g1); (void)write_text_file(p, "0x00\n");

    snprintf(p, sizeof(p), "%s/serialnumber", s409); (void)write_text_file(p, XRING_USB_GENERIC_SERIAL "\n");
    snprintf(p, sizeof(p), "%s/manufacturer", s409); (void)write_text_file(p, "PaeoniaOS\n");
    snprintf(p, sizeof(p), "%s/product", s409);      (void)write_text_file(p, "PaeoniaOS Recovery\n");

    snprintf(p, sizeof(p), "%s/MaxPower", c_b1);      (void)write_text_file(p, "500\n");
    snprintf(p, sizeof(p), "%s/configuration", cs409); (void)write_text_file(p, cfg_name);

    return 0;
}

static int start_standalone_hdcd_for_composite(xring_usb_ctrl_t *usb) {
    if (access("/bin/hdcd", X_OK) != 0) return -ENOENT;

    char fn_hdc[560], ffs_parent[560], ffs_mnt[560], ep1_p[580], ep2_p[580];
    snprintf(fn_hdc,     sizeof(fn_hdc),     "%s/usb_gadget/g1/functions/ffs.hdc", usb->configfs_root);
    snprintf(ffs_parent, sizeof(ffs_parent), "%s/usb-ffs", usb->dev_dir);
    snprintf(ffs_mnt,    sizeof(ffs_mnt),    "%s/usb-ffs/hdc", usb->dev_dir);
    snprintf(ep1_p,      sizeof(ep1_p),      "%s/ep1", ffs_mnt);
    snprintf(ep2_p,      sizeof(ep2_p),      "%s/ep2", ffs_mnt);

    (void)mkdir_0755(fn_hdc);
    (void)mkdir_0755(ffs_parent);
    (void)mkdir_0755(ffs_mnt);
    (void)umount2(ffs_mnt, MNT_DETACH);
    if (mount("hdc", ffs_mnt, "functionfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, "") != 0 && errno != EBUSY) {
        return -errno;
    }

    pid_t pid = fork();
    if (pid < 0) {
        (void)umount2(ffs_mnt, MNT_DETACH);
        return -errno;
    }
    if (pid == 0) {
        (void)setsid();
        int nfd = open("/dev/null", O_RDONLY | O_CLOEXEC);
        if (nfd >= 0) {
            dup2(nfd, STDIN_FILENO);
            if (nfd > 2) close(nfd);
        }
        int lfd = open("/tmp/hdcd.log", O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
        if (lfd >= 0) {
            dup2(lfd, STDOUT_FILENO);
            dup2(lfd, STDERR_FILENO);
            if (lfd > 2) close(lfd);
        }
        int has_shim = (access("/lib64/librec_hdcd_param_shim.so", R_OK) == 0);
        char *envp_shim[] = {
            "PATH=/bin:/sbin:/system/bin:/usr/bin",
            "LD_LIBRARY_PATH=/lib:/lib64:/lib64/platformsdk:/lib64/chipset-sdk:/lib64/chipset-sdk-sp:/lib64/ndk",
            "LD_PRELOAD=/lib64/librec_hdcd_param_shim.so",
            "HOME=/",
            "TERM=vt102",
            NULL
        };
        char *envp_plain[] = {
            "PATH=/bin:/sbin:/system/bin:/usr/bin",
            "LD_LIBRARY_PATH=/lib:/lib64:/lib64/platformsdk:/lib64/chipset-sdk:/lib64/chipset-sdk-sp:/lib64/ndk",
            "HOME=/",
            "TERM=vt102",
            NULL
        };
        char *argv_hdcd[] = { "/bin/hdcd", "-u", "-l", "3", NULL };
        execve("/bin/hdcd", argv_hdcd, has_shim ? envp_shim : envp_plain);
        _exit(127);
    }

    usb->hdcd_pid = pid;

    /* Bounded 1500ms wait for hdcd to write FunctionFS descriptors & instantiate ep1/ep2 */
    for (int waited = 0; waited < 1500; waited += 50) {
        if (access(ep1_p, F_OK) == 0 && access(ep2_p, F_OK) == 0) {
            usb->composite_hdc_active = 1;
            return 0;
        }
        int st = 0;
        if (waitpid(pid, &st, WNOHANG) == pid) {
            usb->hdcd_pid = -1;
            break;
        }
        struct timespec ts = { 0, 50 * 1000 * 1000L };
        nanosleep(&ts, NULL);
    }

    stop_hdcd_daemon(usb);
    return -ETIMEDOUT;
}

static void downgrade_composite_to_acm_only(const xring_usb_ctrl_t *usb) {
    char p[560];
    snprintf(p, sizeof(p), "%s/usb_gadget/g1/UDC", usb->configfs_root);
    (void)write_text_file(p, "\n");
    snprintf(p, sizeof(p), "%s/usb_gadget/g1/configs/b.1/ffs.hdc", usb->configfs_root);
    (void)unlink(p);
    snprintf(p, sizeof(p), "%s/usb_gadget/g1/idProduct", usb->configfs_root);
    (void)write_text_file(p, XRING_USB_PID_ACM_ONLY);
    snprintf(p, sizeof(p), "%s/usb_gadget/g1/bDeviceClass", usb->configfs_root);
    (void)write_text_file(p, "0x02\n");
    snprintf(p, sizeof(p), "%s/usb_gadget/g1/configs/b.1/strings/0x409/configuration", usb->configfs_root);
    (void)write_text_file(p, "acm_rescue\n");
}

/* Dedicated non-blocking UDC watchdog child: runs every 500ms and NEVER blocks on
 * open("/dev/ttyGS0") or waitpid(sh_pid), guaranteeing UDC bind retries and post-PD
 * `not attached` recovery (`dynamic_mode 0->1` + `force_role=2` + rebind) always run! */
static void acm_udc_watchdog_loop(const xring_usb_ctrl_t *usb) {
    (void)setsid();
    int composite_fail_cnt = 0;
    int hdc_linked = usb->composite_hdc_active;
    unsigned bind_pass = 0;
    unsigned not_att_cnt = 0;
    unsigned not_att_rebinds = 0;

    for (;;) {
        if (hdc_linked && usb->hdcd_pid > 0) {
            char proc_p[64];
            snprintf(proc_p, sizeof(proc_p), "/proc/%d", (int)usb->hdcd_pid);
            if (access(proc_p, F_OK) != 0) {
                rec_usb_logf("hdcd pid=%d exited; downgrading to 12d1:5001 pure ACM", (int)usb->hdcd_pid);
                downgrade_composite_to_acm_only(usb);
                hdc_linked = 0;
                (void)bind_g1_udc_bounded(usb->configfs_root, usb->sys_root, ++bind_pass + 1U);
            }
        }

        if (!is_g1_udc_bound(usb->configfs_root)) {
            bind_pass++;
            not_att_cnt = 0;
            unbind_all_gadgets(usb->configfs_root);
            int brc = bind_g1_udc_bounded(usb->configfs_root, usb->sys_root, bind_pass);
            if (brc == 0 || bind_pass <= 3U || (bind_pass % 10U) == 0U) {
                rec_usb_logf("udc-bind pass=%u rc=%d hdc=%d", bind_pass, brc, hdc_linked);
            }
            if (brc != 0 && brc != -ENODEV && hdc_linked) {
                composite_fail_cnt++;
                if (composite_fail_cnt >= 2) {
                    rec_usb_logf("composite bind failed %d times (rc=%d); downgrading to 12d1:5001 ACM",
                                 composite_fail_cnt, brc);
                    downgrade_composite_to_acm_only(usb);
                    hdc_linked = 0;
                    (void)bind_g1_udc_bounded(usb->configfs_root, usb->sys_root, bind_pass + 1U);
                }
            }
        } else if (is_udc_not_attached(usb->sys_root)) {
            if (++not_att_cnt >= 6U) {
                /* ~3s in not-attached state (e.g. post-PD handshake): pulse dynamic_mode + force_role=2 and rebind */
                not_att_cnt = 0;
                bind_pass++;
                not_att_rebinds++;
                if (hdc_linked && not_att_rebinds >= 3U) {
                    rec_usb_logf("not-attached after %u composite rebinds; downgrading to 12d1:5001 pure ACM",
                                 not_att_rebinds);
                    downgrade_composite_to_acm_only(usb);
                    hdc_linked = 0;
                } else {
                    rec_usb_logf("state=not-attached 3s -> pulsing dynamic_mode+force_role=2 & rebind (pass=%u hdc=%d)",
                                 bind_pass, hdc_linked);
                    unbind_all_gadgets(usb->configfs_root);
                }
                struct timespec rts = { 0, 100 * 1000 * 1000L };
                nanosleep(&rts, NULL);
                int brc = bind_g1_udc_bounded(usb->configfs_root, usb->sys_root, bind_pass + 2U);
                rec_usb_logf("rebind-after-not-attached pass=%u rc=%d hdc=%d", bind_pass, brc, hdc_linked);
            }
        } else {
            not_att_cnt = 0;
            not_att_rebinds = 0;
        }

        struct timespec ts = { 0, 500 * 1000 * 1000L };
        nanosleep(&ts, NULL);
    }
}

static void resolve_acm_tty_path(const xring_usb_ctrl_t *usb, char *out, size_t cap) {
    int port_num = 0;
    char pn_path[560], buf[32];
    snprintf(pn_path, sizeof(pn_path), "%s/usb_gadget/g1/functions/acm.gs0/port_num",
             usb->configfs_root);
    if (read_small_text_file(pn_path, buf, sizeof(buf)) > 0) {
        int v = atoi(buf);
        if (v >= 0 && v < 16) port_num = v;
    }
    snprintf(out, cap, "%s/ttyGS%d", usb->dev_dir, port_num);
}

/* Async-signal-safe post-fork write helper for ACM rescue shell execve errors. */
static void usb_write_all_safe(int fd, const char *buf, size_t len) {
    size_t sent = 0U;
    while (sent < len) {
        ssize_t w = write(fd, buf + sent, len - sent);
        if (w < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (w == 0) break;
        sent += (size_t)w;
    }
}

/* Exported for standalone host unit test of /bin/sh execve failure path. */
_Noreturn void xring_usb_exec_shell_or_exit(const char *sh_path, char *const argv[], char *const envp[]);
_Noreturn void xring_usb_exec_shell_or_exit(const char *sh_path, char *const argv[], char *const envp[]) {
    if (sh_path && argv && envp) {
        execve(sh_path, argv, envp);
    } else {
        errno = EINVAL;
    }
    int saved_errno = errno;
    static const char kErrPrefix[] = "\r\n[ERROR] Failed to execute /bin/sh (errno=";
    static const char kErrSuffix[] = ")\r\n";
    char rev[16];
    char msg[96];
    size_t rlen = 0U;
    size_t mlen = 0U;
    unsigned int uerr = (saved_errno > 0) ? (unsigned int)saved_errno : 0U;
    do {
        rev[rlen++] = (char)('0' + (uerr % 10U));
        uerr /= 10U;
    } while (uerr > 0U && rlen < sizeof(rev));
    memcpy(msg + mlen, kErrPrefix, sizeof(kErrPrefix) - 1U);
    mlen += sizeof(kErrPrefix) - 1U;
    while (rlen > 0U && mlen + sizeof(kErrSuffix) < sizeof(msg)) {
        msg[mlen++] = rev[--rlen];
    }
    memcpy(msg + mlen, kErrSuffix, sizeof(kErrSuffix) - 1U);
    mlen += sizeof(kErrSuffix) - 1U;
    usb_write_all_safe(STDERR_FILENO, msg, mlen);
    _exit(127);
}

static void acm_rescue_supervisor_loop(const xring_usb_ctrl_t *usb) {
    (void)setsid();
    char tty_path[512];
    int logged_tty = 0;

    for (;;) {
        if (!is_g1_udc_bound(usb->configfs_root)) {
            struct timespec ts = { 0, 250 * 1000 * 1000L };
            nanosleep(&ts, NULL);
            continue;
        }

        resolve_acm_tty_path(usb, tty_path, sizeof(tty_path));
        (void)xring_populate_sysfs_dev_nodes(usb->sys_root, usb->dev_dir);
        int tfd = open(tty_path, O_RDWR | O_NOCTTY);
        if (tfd < 0) {
            struct timespec ts = { 0, 250 * 1000 * 1000L };
            nanosleep(&ts, NULL);
            continue;
        }
        if (!logged_tty) {
            rec_usb_logf("acm-shell attached to %s", tty_path);
            logged_tty = 1;
        }

        /* Enforce optional 6-digit PBKDF2 PIN only if configured and not yet unlocked */
        rec_pin_state_t pin;
        (void)rec_pin_load_state(usb->pin_hash_path, &pin);
        if (access(XRING_PIN_UNLOCK_STAMP, F_OK) == 0) {
            pin.unlocked = 1;
        }

        while (!rec_pin_is_action_permitted(&pin, REC_AUTH_DEBUG_SENSITIVE)) {
            if (access(XRING_PIN_UNLOCK_STAMP, F_OK) == 0) {
                pin.unlocked = 1;
                break;
            }
            static const char kPrompt[] =
                "\r\n[PaeoniaOS Recovery] Enter 6-digit Recovery PIN to unlock USB Shell: ";
            ssize_t wr = write(tfd, kPrompt, sizeof(kPrompt) - 1U);
            if (wr <= 0) break;

            char line[32] = {0};
            size_t pos = 0;
            while (pos + 1U < sizeof(line)) {
                char ch = 0;
                ssize_t r = read(tfd, &ch, 1);
                if (r <= 0) { pos = 0; break; }
                if (ch == '\r' || ch == '\n') break;
                if (ch >= '0' && ch <= '9') {
                    line[pos++] = ch;
                    (void)write(tfd, "*", 1);
                }
            }
            line[pos] = '\0';
            if (rec_pin_verify_unlock(&pin, line) == 1) {
                xring_usb_mark_pin_unlocked();
                static const char kOk[] = "\r\n[OK] Recovery PIN verified. Launching root shell...\r\n";
                (void)write(tfd, kOk, sizeof(kOk) - 1U);
                break;
            } else {
                static const char kBad[] = "\r\n[DENIED] Invalid 6-digit PIN.\r\n";
                (void)write(tfd, kBad, sizeof(kBad) - 1U);
            }
        }

        if (rec_pin_is_action_permitted(&pin, REC_AUTH_DEBUG_SENSITIVE)) {
            pid_t sh_pid = fork();
            if (sh_pid == 0) {
                (void)setsid();
                (void)ioctl(tfd, TIOCSCTTY, 1);
                dup2(tfd, STDIN_FILENO);
                dup2(tfd, STDOUT_FILENO);
                dup2(tfd, STDERR_FILENO);
                if (tfd > 2) close(tfd);

                static const char kBanner[] =
                    "\r\n============================================================\r\n"
                    " PaeoniaOS Recovery Emergency Root Console\r\n"
                    " Device: Xiaomi 15S Pro (XRING O1) | Zero-GPT-Write Safe Mode\r\n"
                    " Tools : /bin/sh, /bin/toybox, /bin/mkfs.f2fs, /bin/fsck.f2fs, /bin/export-fault-bundle\r\n"
                    "============================================================\r\n";
                (void)write(STDOUT_FILENO, kBanner, sizeof(kBanner) - 1U);

                char *envp[] = {
                    "PATH=/bin:/sbin:/usr/bin",
                    "LD_LIBRARY_PATH=/lib:/lib64:/lib64/platformsdk:/lib64/chipset-sdk-sp",
                    "HOME=/",
                    "TERM=vt102",
                    NULL
                };
                char *argv_sh[] = { "/bin/sh", "-i", NULL };
                xring_usb_exec_shell_or_exit("/bin/sh", argv_sh, envp);
            } else if (sh_pid > 0) {
                close(tfd);
                tfd = -1;
                (void)waitpid(sh_pid, NULL, 0);
            }
        }

        if (tfd >= 0) close(tfd);
        struct timespec ts = { 0, 300 * 1000 * 1000L };
        nanosleep(&ts, NULL);
    }
}

void xring_usb_ctrl_init(xring_usb_ctrl_t *usb,
                         const char *configfs_root,
                         const char *sys_root,
                         const char *dev_dir,
                         const char *pin_hash_path) {
    if (!usb) return;
    memset(usb, 0, sizeof(*usb));
    usb->acm_shell_supervisor_pid = -1;
    usb->udc_watchdog_pid = -1;
    usb->hdcd_pid = -1;
    usb->composite_hdc_active = 0;
    usb->ffs_ep0 = -1;
    usb->ffs_ep_out = -1;
    usb->ffs_ep_in = -1;
    usb->ffs_rx_pipe_r = -1;
    usb->ffs_rx_ctl_w = -1;
    usb->ffs_rx_pid = -1;
    usb->fb_rx_framed = 0;
    usb->fb_dl_timeout_ms = 0U;
    usb->fb_max_packet_override = 0U;
    usb->fb_dl_last_rx_ms = 0ULL;
    reset_fb_rx_parser_state(usb);
    snprintf(usb->configfs_root, sizeof(usb->configfs_root), "%s",
             (configfs_root && configfs_root[0]) ? configfs_root : "/config");
    snprintf(usb->sys_root, sizeof(usb->sys_root), "%s",
             (sys_root && sys_root[0]) ? sys_root : "/sys");
    snprintf(usb->dev_dir, sizeof(usb->dev_dir), "%s",
             (dev_dir && dev_dir[0]) ? dev_dir : "/dev");
    snprintf(usb->pin_hash_path, sizeof(usb->pin_hash_path), "%s",
             (pin_hash_path && pin_hash_path[0])
                 ? pin_hash_path
                 : "/data/vendor/dijun/recovery_pin.hash");
}

void xring_usb_mark_pin_unlocked(void) {
    (void)write_text_file(XRING_PIN_UNLOCK_STAMP, "1\n");
}

int xring_usb_start_rescue_acm(xring_usb_ctrl_t *usb, int spawn_daemon) {
    if (!usb) return -1;
    close_ffs_endpoints(usb);
    stop_acm_supervisor(usb);
    stop_hdcd_daemon(usb);

    rec_pin_state_t pin;
    (void)rec_pin_load_state(usb->pin_hash_path, &pin);
    if (access(XRING_PIN_UNLOCK_STAMP, F_OK) == 0) {
        pin.unlocked = 1;
    }
    int allow_hdcd = spawn_daemon && rec_pin_is_action_permitted(&pin, REC_AUTH_DEBUG_SENSITIVE);

    /* Configure standard OpenHarmony VID:PID 0x12d1:0x5000 (Composite ACM+HDC) or 0x12d1:0x5001 (ACM-only) */
    if (setup_gadget_common_skeleton(usb,
                                     XRING_USB_VID_HMOS,
                                     allow_hdcd ? XRING_USB_PID_ACM_HDC : XRING_USB_PID_ACM_ONLY,
                                     allow_hdcd ? "0x00\n" : "0x02\n",
                                     allow_hdcd ? "acm_hdc_rescue\n" : "acm_rescue\n") != 0) {
        return -2;
    }

    char fn_acm[560], link_acm[560], fn_hdc[560], link_hdc[560];
    snprintf(fn_acm,   sizeof(fn_acm),   "%s/usb_gadget/g1/functions/acm.gs0", usb->configfs_root);
    snprintf(link_acm, sizeof(link_acm), "%s/usb_gadget/g1/configs/b.1/acm.gs0", usb->configfs_root);
    snprintf(fn_hdc,   sizeof(fn_hdc),   "%s/usb_gadget/g1/functions/ffs.hdc", usb->configfs_root);
    snprintf(link_hdc, sizeof(link_hdc), "%s/usb_gadget/g1/configs/b.1/ffs.hdc", usb->configfs_root);

    (void)mkdir_0755(fn_acm);
    (void)symlink(fn_acm, link_acm);

    if (allow_hdcd) {
        if (start_standalone_hdcd_for_composite(usb) == 0) {
            (void)symlink(fn_hdc, link_hdc);
        } else {
            /* Graceful downgrade to pure ACM 12d1:5001 when hdcd unavailable or ep1/ep2 not ready */
            downgrade_composite_to_acm_only(usb);
        }
    }

    /* Attempt immediate bounded UDC bind if e1ac0000.dwc3 is already up; supervisor continues retrying */
    int brc = bind_g1_udc_bounded(usb->configfs_root, usb->sys_root, 1U);
    if (brc != 0 && brc != -ENODEV && usb->composite_hdc_active) {
        stop_hdcd_daemon(usb);
        downgrade_composite_to_acm_only(usb);
        (void)bind_g1_udc_bounded(usb->configfs_root, usb->sys_root, 2U);
    }

    /* Synthesize `/dev/ttyGS0` node immediately for non-devtmpfs kernel */
    (void)xring_populate_sysfs_dev_nodes(usb->sys_root, usb->dev_dir);
    usb->mode = XRING_USB_MODE_RESCUE_ACM;

    if (spawn_daemon) {
        pid_t wd_pid = fork();
        if (wd_pid == 0) {
            acm_udc_watchdog_loop(usb);
            _exit(0);
        } else if (wd_pid > 0) {
            usb->udc_watchdog_pid = wd_pid;
        }

        pid_t pid = fork();
        if (pid == 0) {
            acm_rescue_supervisor_loop(usb);
            _exit(0);
        } else if (pid > 0) {
            usb->acm_shell_supervisor_pid = pid;
        }
    }
    return 0;
}

int xring_usb_enter_fastboot_ffs(xring_usb_ctrl_t *usb) {
    if (!usb) return -1;
    stop_acm_supervisor(usb);
    stop_hdcd_daemon(usb);
    close_ffs_endpoints(usb);

    if (setup_gadget_common_skeleton(usb,
                                     XRING_USB_VID_FASTBOOT,
                                     XRING_USB_PID_FASTBOOT,
                                     "0x00\n",
                                     "fastbootd\n") != 0) {
        return -2;
    }

    char fn_ffs[560], ffs_mnt_parent[560], ffs_mnt[560], ep0_p[580], ep_out_p[580], ep_in_p[580];
    char link_ffs[560], udc_p[560];
    snprintf(fn_ffs,         sizeof(fn_ffs),         "%s/usb_gadget/g1/functions/ffs.fastboot", usb->configfs_root);
    snprintf(ffs_mnt_parent, sizeof(ffs_mnt_parent), "%s/usb-ffs", usb->dev_dir);
    snprintf(ffs_mnt,        sizeof(ffs_mnt),        "%s/usb-ffs/fastboot", usb->dev_dir);
    snprintf(ep0_p,          sizeof(ep0_p),          "%s/ep0", ffs_mnt);
    /* rec_fastbootd_build_ffs_descriptors declares ep1=0x81 (BULK IN) and ep2=0x02 (BULK OUT) */
    snprintf(ep_in_p,        sizeof(ep_in_p),        "%s/ep1", ffs_mnt);
    snprintf(ep_out_p,       sizeof(ep_out_p),       "%s/ep2", ffs_mnt);
    snprintf(link_ffs,       sizeof(link_ffs),       "%s/usb_gadget/g1/configs/b.1/ffs.fastboot", usb->configfs_root);
    snprintf(udc_p,          sizeof(udc_p),          "%s/usb_gadget/g1/UDC", usb->configfs_root);

    (void)mkdir_0755(fn_ffs);
    (void)mkdir_0755(ffs_mnt_parent);
    (void)mkdir_0755(ffs_mnt);
    (void)mount("fastboot", ffs_mnt, "functionfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, "");

    int ep0 = open(ep0_p, O_RDWR | O_CLOEXEC);
    if (ep0 < 0) return -3;

    uint8_t desc_buf[256];
    uint8_t str_buf[128];
    size_t dlen = rec_fastbootd_build_ffs_descriptors(desc_buf, sizeof(desc_buf));
    size_t slen = rec_fastbootd_build_ffs_strings(str_buf, sizeof(str_buf));
    if (dlen == 0 || slen == 0 ||
        write(ep0, desc_buf, dlen) != (ssize_t)dlen ||
        write(ep0, str_buf, slen) != (ssize_t)slen) {
        close(ep0);
        return -4;
    }

    int ep_out = open(ep_out_p, O_RDONLY | O_CLOEXEC);
    int ep_in  = open(ep_in_p,  O_WRONLY | O_CLOEXEC);
    if (ep_out < 0 || ep_in < 0) {
        if (ep_out >= 0) close(ep_out);
        if (ep_in >= 0)  close(ep_in);
        close(ep0);
        return -5;
    }

    usb->ffs_ep0 = ep0;
    usb->ffs_ep_out = ep_out;
    usb->ffs_ep_in = ep_in;

    (void)symlink(fn_ffs, link_ffs);
    int fb_brc = bind_g1_udc_bounded(usb->configfs_root, usb->sys_root, 1U);
    (void)xring_usb_start_fastboot_rx_pump(usb);
    rec_usb_logf("fastbootd ffs ready ep_in=%s ep_out=%s bind_rc=%d rx_pid=%d framed=%d",
                 ep_in_p, ep_out_p, fb_brc, (int)usb->ffs_rx_pid, usb->fb_rx_framed);

    usb->mode = XRING_USB_MODE_FASTBOOT_FFS;
    usb->last_fb_summary[0] = '\0';
    return 0;
}

static void send_fb_packet(int ep_in, const char *pkt) {
    if (ep_in < 0 || !pkt || !pkt[0]) return;
    size_t len = strlen(pkt);
    for (int tries = 0; tries < 4; ++tries) {
        ssize_t wr = write(ep_in, pkt, len);
        if (wr >= 0 || errno != EINTR) break;
    }
}

static int step_fastboot_ffs_framed(xring_usb_ctrl_t *usb, rec_fastbootd_ctx_t *fb) {
    static uint8_t s_fb_framed_buf[256U * 1024U];
    int rx_fd = usb->ffs_rx_pipe_r;
    if (rx_fd < 0) return 0;

    uint32_t to_ms = usb->fb_dl_timeout_ms ? usb->fb_dl_timeout_ms : XRING_FB_RX_DEFAULT_TIMEOUT_MS;
    if (fb->pending_dl_expect > 0U && usb->fb_dl_last_rx_ms == 0ULL) {
        usb->fb_dl_last_rx_ms = usb_monotonic_ms();
    }

    struct pollfd pfd = { rx_fd, POLLIN, 0 };
    int entry_timeout_ms = (fb->pending_dl_expect > 0U) ? 2 : 0;
    int prc = poll(&pfd, 1U, entry_timeout_ms);
    if (prc <= 0 || !(pfd.revents & POLLIN)) {
        if (prc > 0 && (pfd.revents & (POLLHUP | POLLERR))) {
            if (fb->pending_dl_expect > 0U) {
                fb->pending_dl_expect = 0U;
                fb->dl_size = 0U;
                usb->fb_dl_last_rx_ms = 0ULL;
                snprintf(usb->last_fb_summary, sizeof(usb->last_fb_summary),
                         "download aborted: usb disconnect");
                fb_restart_or_stop_pump(usb);
                return 1;
            }
            fb_restart_or_stop_pump(usb);
            return 0;
        }
        if (fb->pending_dl_expect > 0U &&
            (usb_monotonic_ms() - usb->fb_dl_last_rx_ms >= (uint64_t)to_ms)) {
            fb->pending_dl_expect = 0U;
            fb->dl_size = 0U;
            usb->fb_dl_last_rx_ms = 0ULL;
            /* Restart rx_pump BEFORE replying FAIL so the stale child cannot steal next cmd */
            fb_restart_or_stop_pump(usb);
            send_fb_packet(usb->ffs_ep_in, "FAILDownload timeout");
            snprintf(usb->last_fb_summary, sizeof(usb->last_fb_summary),
                     "download -> FAILDownload timeout");
            return 1;
        }
        return 0;
    }

    const uint64_t slice_start_ms = usb_monotonic_ms();
    int handled = 0;

    for (;;) {
        if (handled && (usb_monotonic_ms() - slice_start_ms >= 40ULL)) break;

        /* Phase A: Assemble 8-byte internal pipe message header */
        while (usb->fb_rx_msg_kind == 0U && usb->fb_rx_hdr_got < sizeof(usb->fb_rx_hdr)) {
            ssize_t hr = read(rx_fd,
                              usb->fb_rx_hdr + usb->fb_rx_hdr_got,
                              sizeof(usb->fb_rx_hdr) - usb->fb_rx_hdr_got);
            if (hr > 0) {
                usb->fb_rx_hdr_got += (size_t)hr;
                handled = 1;
                continue;
            }
            if (hr < 0 && errno == EINTR) continue;
            if (hr < 0 && errno == EAGAIN) {
                if (usb_monotonic_ms() - slice_start_ms < 40ULL) {
                    struct pollfd wp = { rx_fd, POLLIN, 0 };
                    int wms = (fb->pending_dl_expect > 0U || usb->fb_rx_hdr_got > 0U) ? 2 : 0;
                    if (poll(&wp, 1U, wms) > 0 && (wp.revents & POLLIN)) continue;
                }
            }
            return handled;
        }

        if (usb->fb_rx_msg_kind == 0U) {
            xring_fb_rx_hdr_t hdr;
            memcpy(&hdr, usb->fb_rx_hdr, sizeof(hdr));
            usb->fb_rx_hdr_got = 0U;

            if (hdr.kind == XRING_FB_RX_MSG_OVERFLOW) {
                fb->pending_dl_expect = 0U;
                fb->dl_size = 0U;
                usb->fb_dl_last_rx_ms = 0ULL;
                fb_rearm_cmd_pump(usb);
                send_fb_packet(usb->ffs_ep_in, "FAILDownload payload exceeds declared size");
                snprintf(usb->last_fb_summary, sizeof(usb->last_fb_summary),
                         "download -> FAILDownload payload exceeds declared size");
                return 1;
            }
            if (hdr.kind == XRING_FB_RX_MSG_DISCONNECT) {
                fb->pending_dl_expect = 0U;
                fb->dl_size = 0U;
                usb->fb_dl_last_rx_ms = 0ULL;
                fb_rearm_cmd_pump(usb);
                snprintf(usb->last_fb_summary, sizeof(usb->last_fb_summary),
                         "download aborted: usb disconnect");
                return 1;
            }
            if (hdr.kind != XRING_FB_RX_MSG_CMD && hdr.kind != XRING_FB_RX_MSG_DATA) {
                fb->pending_dl_expect = 0U;
                fb->dl_size = 0U;
                usb->fb_dl_last_rx_ms = 0ULL;
                if (usb->ffs_ep_out >= 0) (void)xring_usb_start_fastboot_rx_pump(usb);
                return 1;
            }
            usb->fb_rx_msg_kind = hdr.kind;
            usb->fb_rx_msg_rem = hdr.len;
            if (hdr.kind == XRING_FB_RX_MSG_CMD) {
                usb->fb_rx_cmd_got = 0U;
                usb->fb_rx_cmd_overflow = (hdr.len > XRING_FB_RX_MAX_CMD_BYTES) ? 1 : 0;
            }
        }

        /* Phase B: Download payload frame */
        if (usb->fb_rx_msg_kind == XRING_FB_RX_MSG_DATA) {
            if (usb->fb_rx_msg_rem == 0U) {
                usb->fb_rx_msg_kind = 0U;
                continue;
            }
            size_t ask = usb->fb_rx_msg_rem < sizeof(s_fb_framed_buf)
                             ? (size_t)usb->fb_rx_msg_rem
                             : sizeof(s_fb_framed_buf);
            ssize_t r = read(rx_fd, s_fb_framed_buf, ask);
            if (r < 0) {
                if (errno == EINTR) continue;
                if (errno == EAGAIN && (usb_monotonic_ms() - slice_start_ms < 40ULL)) {
                    struct pollfd wp = { rx_fd, POLLIN, 0 };
                    if (poll(&wp, 1U, 2) > 0 && (wp.revents & POLLIN)) continue;
                }
                break;
            }
            if (r == 0) break;
            handled = 1;
            usb->fb_rx_msg_rem -= (uint32_t)r;
            if (usb->fb_rx_msg_rem == 0U) {
                usb->fb_rx_msg_kind = 0U;
            }

            if (fb->pending_dl_expect == 0U) {
                continue; /* Discard stale bytes safely */
            }
            usb->fb_dl_last_rx_ms = usb_monotonic_ms();

            char resp[FB_RESP_CAP] = {0};
            int done = rec_fastbootd_feed_download(fb, s_fb_framed_buf, (size_t)r, resp);
            if (done > 0) {
                usb->fb_dl_last_rx_ms = 0ULL;
                if (usb->fb_rx_msg_rem > 0U) {
                    fb_restart_or_stop_pump(usb);
                } else {
                    fb_rearm_cmd_pump(usb);
                }
                if (resp[0]) {
                    send_fb_packet(usb->ffs_ep_in, resp);
                    snprintf(usb->last_fb_summary, sizeof(usb->last_fb_summary),
                             "download %zu MiB -> %s",
                             fb->dl_size / (1024U * 1024U), resp);
                }
                return 1;
            }
            if (done < 0) {
                fb->pending_dl_expect = 0U;
                fb->dl_size = 0U;
                usb->fb_dl_last_rx_ms = 0ULL;
                /* Child may still be blocked inside download loop; kill & restart BEFORE FAIL! */
                fb_restart_or_stop_pump(usb);
                if (resp[0]) {
                    send_fb_packet(usb->ffs_ep_in, resp);
                }
                snprintf(usb->last_fb_summary, sizeof(usb->last_fb_summary),
                         "download -> %s", resp[0] ? resp : "FAIL");
                return 1;
            }
            continue;
        }

        /* Phase C: Single Fastboot command frame */
        if (usb->fb_rx_msg_kind == XRING_FB_RX_MSG_CMD) {
            while (usb->fb_rx_msg_rem > 0U) {
                ssize_t r;
                if (usb->fb_rx_cmd_overflow) {
                    size_t ask = usb->fb_rx_msg_rem < sizeof(s_fb_framed_buf)
                                     ? (size_t)usb->fb_rx_msg_rem
                                     : sizeof(s_fb_framed_buf);
                    r = read(rx_fd, s_fb_framed_buf, ask);
                } else {
                    size_t cap_rem = XRING_FB_RX_MAX_CMD_BYTES - usb->fb_rx_cmd_got;
                    size_t ask = usb->fb_rx_msg_rem < cap_rem ? (size_t)usb->fb_rx_msg_rem : cap_rem;
                    r = read(rx_fd, usb->fb_rx_cmd_buf + usb->fb_rx_cmd_got, ask);
                }
                if (r > 0) {
                    handled = 1;
                    if (!usb->fb_rx_cmd_overflow) {
                        usb->fb_rx_cmd_got += (size_t)r;
                    }
                    usb->fb_rx_msg_rem -= (uint32_t)r;
                    continue;
                }
                if (r < 0 && errno == EINTR) continue;
                if (r < 0 && errno == EAGAIN && (usb_monotonic_ms() - slice_start_ms < 40ULL)) {
                    struct pollfd wp = { rx_fd, POLLIN, 0 };
                    if (poll(&wp, 1U, 2) > 0 && (wp.revents & POLLIN)) continue;
                }
                return handled;
            }

            usb->fb_rx_msg_kind = 0U;
            if (usb->fb_rx_cmd_overflow) {
                usb->fb_rx_cmd_overflow = 0;
                usb->fb_rx_cmd_got = 0U;
                fb_rearm_cmd_pump(usb);
                send_fb_packet(usb->ffs_ep_in, "FAILCommand too long");
                snprintf(usb->last_fb_summary, sizeof(usb->last_fb_summary),
                         "<oversized> -> FAILCommand too long");
                return 1;
            }

            size_t clen = usb->fb_rx_cmd_got;
            usb->fb_rx_cmd_got = 0U;
            usb->fb_rx_cmd_buf[clen] = '\0';
            while (clen > 0U &&
                   (usb->fb_rx_cmd_buf[clen - 1U] == '\r' ||
                    usb->fb_rx_cmd_buf[clen - 1U] == '\n')) {
                usb->fb_rx_cmd_buf[--clen] = '\0';
            }

            char resp[FB_RESP_CAP] = {0};
            (void)rec_fastbootd_handle_cmd(fb, usb->fb_rx_cmd_buf, resp);

            /* Arm child BEFORE writing DATA/OKAY so ep_out is immediately queued for host! */
            if (fb->pending_dl_expect > 0U) {
                usb->fb_dl_last_rx_ms = usb_monotonic_ms();
                uint32_t mps = usb->fb_max_packet_override;
                if (mps == 0U) {
                    mps = xring_usb_detect_ep_maxpacket(usb->ffs_ep_out, usb->sys_root);
                }
                if (fb_send_rx_ctl(usb, (uint64_t)fb->pending_dl_expect, mps) != 0) {
                    /* Never reply DATA<hex> when rx_pump cannot be armed for the payload! */
                    fb->pending_dl_expect = 0U;
                    fb->dl_size = 0U;
                    usb->fb_dl_last_rx_ms = 0ULL;
                    fb_restart_or_stop_pump(usb);
                    snprintf(resp, sizeof(resp), "FAILUSB RX pump unavailable");
                }
            } else {
                fb_rearm_cmd_pump(usb);
            }

            for (uint32_t i = 0; i < fb->info_count; ++i) {
                send_fb_packet(usb->ffs_ep_in, fb->info_lines[i]);
            }
            if (resp[0]) {
                send_fb_packet(usb->ffs_ep_in, resp);
            }
            snprintf(usb->last_fb_summary, sizeof(usb->last_fb_summary),
                     "%s -> %s", usb->fb_rx_cmd_buf, resp);
            return 1;
        }
    }

    return handled;
}

int xring_usb_step_fastboot_ffs(xring_usb_ctrl_t *usb, rec_fastbootd_ctx_t *fb) {
    if (!usb || !fb || usb->mode != XRING_USB_MODE_FASTBOOT_FFS) {
        return 0;
    }
    if (usb->fb_rx_framed) {
        return step_fastboot_ffs_framed(usb, fb);
    }

    int rx_fd = (usb->ffs_rx_pipe_r >= 0) ? usb->ffs_rx_pipe_r : usb->ffs_ep_out;
    if (rx_fd < 0) return 0;

    struct pollfd pfd = { rx_fd, POLLIN, 0 };
    int entry_timeout_ms = (fb->pending_dl_expect > 0U) ? 2 : 0;
    if (poll(&pfd, 1U, entry_timeout_ms) <= 0 || !(pfd.revents & POLLIN)) {
        if (fb->pending_dl_expect > 0U && usb->fb_dl_timeout_ms > 0U &&
            usb->fb_dl_last_rx_ms > 0ULL &&
            (usb_monotonic_ms() - usb->fb_dl_last_rx_ms >= (uint64_t)usb->fb_dl_timeout_ms)) {
            fb->pending_dl_expect = 0U;
            fb->dl_size = 0U;
            usb->fb_dl_last_rx_ms = 0ULL;
            send_fb_packet(usb->ffs_ep_in, "FAILDownload timeout");
            snprintf(usb->last_fb_summary, sizeof(usb->last_fb_summary),
                     "download -> FAILDownload timeout");
            return 1;
        }
        return 0;
    }

    if (fb->pending_dl_expect > 0U) {
        static uint8_t s_fb_rx_chunk[256U * 1024U];
        const uint64_t slice_start_ms = usb_monotonic_ms();
        int handled = 0;
        for (;;) {
            if (fb->pending_dl_expect == 0U) break;
            if (handled) {
                if (usb_monotonic_ms() - slice_start_ms >= 40ULL) break;
                struct pollfd bpfd = { rx_fd, POLLIN, 0 };
                if (poll(&bpfd, 1U, 2) <= 0 || !(bpfd.revents & POLLIN)) break;
            }
            size_t rem = fb->pending_dl_expect;
            size_t ask = rem < sizeof(s_fb_rx_chunk) ? rem : sizeof(s_fb_rx_chunk);
            ssize_t r = read(rx_fd, s_fb_rx_chunk, ask);
            if (r < 0) {
                if (errno == EINTR) continue;
                if (errno == EAGAIN) {
                    if (usb_monotonic_ms() - slice_start_ms >= 40ULL) break;
                    struct pollfd epfd = { rx_fd, POLLIN, 0 };
                    if (poll(&epfd, 1U, 2) <= 0 || !(epfd.revents & POLLIN)) break;
                    continue;
                }
                break;
            }
            if (r == 0) break;
            handled = 1;
            usb->fb_dl_last_rx_ms = usb_monotonic_ms();

            char resp[FB_RESP_CAP] = {0};
            int done = rec_fastbootd_feed_download(fb, s_fb_rx_chunk, (size_t)r, resp);
            if (done != 0) {
                if (done < 0) {
                    fb->pending_dl_expect = 0U;
                    fb->dl_size = 0U;
                }
                usb->fb_dl_last_rx_ms = 0ULL;
                if (resp[0]) {
                    send_fb_packet(usb->ffs_ep_in, resp);
                    snprintf(usb->last_fb_summary, sizeof(usb->last_fb_summary),
                             "download %zu MiB -> %s",
                             fb->dl_size / (1024U * 1024U), resp);
                }
                break;
            }
        }
        return handled;
    }

    char cmd_buf[128] = {0};
    ssize_t r = read(rx_fd, cmd_buf, sizeof(cmd_buf) - 1U);
    if (r <= 0) return 0;
    cmd_buf[r] = '\0';
    while (r > 0 && (cmd_buf[r - 1] == '\r' || cmd_buf[r - 1] == '\n')) {
        cmd_buf[--r] = '\0';
    }

    char resp[FB_RESP_CAP] = {0};
    (void)rec_fastbootd_handle_cmd(fb, cmd_buf, resp);
    if (fb->pending_dl_expect > 0U) {
        usb->fb_dl_last_rx_ms = usb_monotonic_ms();
    }
    for (uint32_t i = 0; i < fb->info_count; ++i) {
        send_fb_packet(usb->ffs_ep_in, fb->info_lines[i]);
    }
    if (resp[0]) {
        send_fb_packet(usb->ffs_ep_in, resp);
    }
    snprintf(usb->last_fb_summary, sizeof(usb->last_fb_summary), "%s -> %s", cmd_buf, resp);
    return 1;
}

int xring_usb_exit_fastboot_to_rescue(xring_usb_ctrl_t *usb, int spawn_daemon) {
    if (!usb) return -1;
    close_ffs_endpoints(usb);
    char ffs_mnt[560];
    snprintf(ffs_mnt, sizeof(ffs_mnt), "%s/usb-ffs/fastboot", usb->dev_dir);
    (void)umount2(ffs_mnt, MNT_DETACH);
    return xring_usb_start_rescue_acm(usb, spawn_daemon);
}

static int ffs_hdc_tx_bridge(const rec_hdc_pkt_hdr_t *hdr,
                             const uint8_t *payload, size_t payload_len,
                             void *user_ctx) {
    xring_usb_ctrl_t *usb = (xring_usb_ctrl_t *)user_ctx;
    if (!usb || usb->ffs_ep_in < 0 || !hdr) return -1;
    uint8_t raw_hdr[24];
    rec_hdc_pack_header(hdr, raw_hdr);
    if (write(usb->ffs_ep_in, raw_hdr, sizeof(raw_hdr)) != (ssize_t)sizeof(raw_hdr)) {
        return -1;
    }
    if (payload_len > 0U && payload) {
        size_t sent = 0U;
        while (sent < payload_len) {
            ssize_t w = write(usb->ffs_ep_in, payload + sent, payload_len - sent);
            if (w <= 0) {
                if (w < 0 && errno == EINTR) continue;
                return -2;
            }
            sent += (size_t)w;
        }
    }
    return 0;
}

int xring_usb_enter_hdc_sideload(xring_usb_ctrl_t *usb,
                                 rec_hdc_sideload_t *sl,
                                 const char *stage_file_path,
                                 int verify_enabled) {
    if (!usb || !sl) return -1;
    stop_acm_supervisor(usb);
    stop_hdcd_daemon(usb);
    close_ffs_endpoints(usb);

    if (rec_hdc_sideload_init(sl,
                              (stage_file_path && stage_file_path[0])
                                  ? stage_file_path : "/tmp/hdc_sideload_pkg.zip",
                              verify_enabled,
                              ffs_hdc_tx_bridge, usb) != 0) {
        return -1;
    }

    if (setup_gadget_common_skeleton(usb,
                                     XRING_USB_VID_HMOS,
                                     XRING_USB_PID_ACM_HDC,
                                     "0x00\n",
                                     "hdc_sideload\n") != 0) {
        return -2;
    }

    char fn_hdc[560], ffs_parent[560], ffs_mnt[560], ep0_p[580], ep_out_p[580], ep_in_p[580];
    char link_hdc[560], udc_p[560];
    snprintf(fn_hdc,     sizeof(fn_hdc),     "%s/usb_gadget/g1/functions/ffs.hdc", usb->configfs_root);
    snprintf(ffs_parent, sizeof(ffs_parent), "%s/usb-ffs", usb->dev_dir);
    snprintf(ffs_mnt,    sizeof(ffs_mnt),    "%s/usb-ffs/hdc", usb->dev_dir);
    snprintf(ep0_p,      sizeof(ep0_p),      "%s/ep0", ffs_mnt);
    snprintf(ep_out_p,   sizeof(ep_out_p),   "%s/ep1", ffs_mnt);
    snprintf(ep_in_p,    sizeof(ep_in_p),    "%s/ep2", ffs_mnt);
    snprintf(link_hdc,   sizeof(link_hdc),   "%s/usb_gadget/g1/configs/b.1/ffs.hdc", usb->configfs_root);
    snprintf(udc_p,      sizeof(udc_p),      "%s/usb_gadget/g1/UDC", usb->configfs_root);

    (void)mkdir_0755(fn_hdc);
    (void)mkdir_0755(ffs_parent);
    (void)mkdir_0755(ffs_mnt);
    (void)mount("hdc", ffs_mnt, "functionfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, "");

    int ep0 = open(ep0_p, O_RDWR | O_CLOEXEC);
    if (ep0 < 0) {
        usb->mode = XRING_USB_MODE_HDC_SIDELOAD;
        return -3;
    }

    uint8_t desc_buf[256];
    uint8_t str_buf[128];
    size_t dlen = rec_hdc_build_ffs_descriptors(desc_buf, sizeof(desc_buf));
    size_t slen = rec_hdc_build_ffs_strings(str_buf, sizeof(str_buf));
    if (dlen == 0U || slen == 0U ||
        write(ep0, desc_buf, dlen) != (ssize_t)dlen ||
        write(ep0, str_buf, slen) != (ssize_t)slen) {
        close(ep0);
        return -4;
    }

    int ep_out = open(ep_out_p, O_RDONLY | O_CLOEXEC);
    int ep_in  = open(ep_in_p,  O_WRONLY | O_CLOEXEC);
    if (ep_out < 0 || ep_in < 0) {
        if (ep_out >= 0) close(ep_out);
        if (ep_in >= 0)  close(ep_in);
        close(ep0);
        return -5;
    }

    usb->ffs_ep0    = ep0;
    usb->ffs_ep_out = ep_out;
    usb->ffs_ep_in  = ep_in;

    (void)symlink(fn_hdc, link_hdc);
    (void)bind_g1_udc_bounded(usb->configfs_root, usb->sys_root, 1U);
    start_ffs_rx_pump(usb);

    usb->mode = XRING_USB_MODE_HDC_SIDELOAD;
    return 0;
}

int xring_usb_step_hdc_sideload(xring_usb_ctrl_t *usb, rec_hdc_sideload_t *sl) {
    if (!usb || !sl || usb->mode != XRING_USB_MODE_HDC_SIDELOAD) {
        return 0;
    }
    int rx_fd = (usb->ffs_rx_pipe_r >= 0) ? usb->ffs_rx_pipe_r : usb->ffs_ep_out;
    if (rx_fd < 0) return 0;

    struct pollfd pfd = { rx_fd, POLLIN, 0 };
    int entry_to = (sl->state == REC_HDC_STREAMING) ? 2 : 0;
    if (poll(&pfd, 1U, entry_to) <= 0 || !(pfd.revents & POLLIN)) {
        return 0;
    }

    const uint64_t slice_start_ms = usb_monotonic_ms();
    int frames_done = 0;
    int progress = 0;

    for (;;) {
        if (sl->state == REC_HDC_COMPLETED || sl->state == REC_HDC_FAILED) break;
        if (progress) {
            if (usb_monotonic_ms() - slice_start_ms >= 40ULL) break;
            struct pollfd bpfd = { rx_fd, POLLIN, 0 };
            int wait_ms = (sl->state == REC_HDC_STREAMING ||
                           usb->hdc_rx_hdr_got > 0U || usb->hdc_rx_pay_got > 0U) ? 2 : 0;
            if (poll(&bpfd, 1U, wait_ms) <= 0 || !(bpfd.revents & POLLIN)) break;
        }

        /* Phase A: Assemble 24-byte wire header persistently (never drop partial bytes!) */
        while (usb->hdc_rx_hdr_got < sizeof(usb->hdc_rx_hdr)) {
            ssize_t hr = read(rx_fd,
                              usb->hdc_rx_hdr + usb->hdc_rx_hdr_got,
                              sizeof(usb->hdc_rx_hdr) - usb->hdc_rx_hdr_got);
            if (hr > 0) {
                usb->hdc_rx_hdr_got += (size_t)hr;
                progress = 1;
                continue;
            }
            if (hr < 0 && errno == EINTR) continue;
            if (hr < 0 && errno == EAGAIN) {
                if (usb_monotonic_ms() - slice_start_ms < 40ULL) {
                    struct pollfd hpfd = { rx_fd, POLLIN, 0 };
                    if (poll(&hpfd, 1U, 2) > 0 && (hpfd.revents & POLLIN)) continue;
                }
            }
            return frames_done > 0 ? frames_done : progress;
        }

        if (usb->hdc_rx_pay_got == 0U) {
            if (rec_hdc_unpack_header(usb->hdc_rx_hdr, &usb->hdc_rx_cur_hdr) != 0) {
                usb->hdc_rx_hdr_got = 0U;
                usb->hdc_rx_pay_got = 0U;
                return -1;
            }
            if (usb->hdc_rx_cur_hdr.data_length > usb->hdc_rx_buf_cap) {
                size_t want = usb->hdc_rx_cur_hdr.data_length;
                if (want < 256U * 1024U) want = 256U * 1024U;
                uint8_t *nb = (uint8_t *)realloc(usb->hdc_rx_buf, want);
                if (!nb) {
                    usb->hdc_rx_hdr_got = 0U;
                    usb->hdc_rx_pay_got = 0U;
                    return -2;
                }
                usb->hdc_rx_buf = nb;
                usb->hdc_rx_buf_cap = want;
            }
        }

        /* Phase B: Assemble payload persistently into reusable buffer */
        while (usb->hdc_rx_pay_got < usb->hdc_rx_cur_hdr.data_length) {
            size_t rem = usb->hdc_rx_cur_hdr.data_length - usb->hdc_rx_pay_got;
            ssize_t pr = read(rx_fd, usb->hdc_rx_buf + usb->hdc_rx_pay_got, rem);
            if (pr > 0) {
                usb->hdc_rx_pay_got += (size_t)pr;
                progress = 1;
                continue;
            }
            if (pr < 0 && errno == EINTR) continue;
            if (pr < 0 && errno == EAGAIN) {
                if (usb_monotonic_ms() - slice_start_ms < 40ULL) {
                    struct pollfd dpfd = { rx_fd, POLLIN, 0 };
                    if (poll(&dpfd, 1U, 2) > 0 && (dpfd.revents & POLLIN)) continue;
                }
            }
            return frames_done > 0 ? frames_done : progress;
        }

        /* Phase C: Complete frame assembled; reset parser before dispatching */
        rec_hdc_pkt_hdr_t frame_hdr = usb->hdc_rx_cur_hdr;
        uint32_t pay_len = frame_hdr.data_length;
        usb->hdc_rx_hdr_got = 0U;
        usb->hdc_rx_pay_got = 0U;

        int rc = rec_hdc_sideload_feed_packet(sl, &frame_hdr,
                                              pay_len > 0U ? usb->hdc_rx_buf : NULL,
                                              pay_len);
        if (rc != 0) return rc;
        frames_done++;
        progress = 1;
    }

    return frames_done > 0 ? frames_done : progress;
}

int xring_usb_exit_hdc_to_rescue(xring_usb_ctrl_t *usb,
                                 rec_hdc_sideload_t *sl,
                                 int spawn_daemon) {
    if (sl) rec_hdc_sideload_close(sl);
    if (!usb) return -1;
    close_ffs_endpoints(usb);
    char ffs_mnt[560];
    snprintf(ffs_mnt, sizeof(ffs_mnt), "%s/usb-ffs/hdc", usb->dev_dir);
    (void)umount2(ffs_mnt, MNT_DETACH);
    return xring_usb_start_rescue_acm(usb, spawn_daemon);
}

void xring_usb_ctrl_shutdown(xring_usb_ctrl_t *usb) {
    if (!usb) return;
    stop_acm_supervisor(usb);
    stop_hdcd_daemon(usb);
    close_ffs_endpoints(usb);
    if (usb->configfs_root[0]) {
        unbind_all_gadgets(usb->configfs_root);
    }
    usb->mode = XRING_USB_MODE_NONE;
}
