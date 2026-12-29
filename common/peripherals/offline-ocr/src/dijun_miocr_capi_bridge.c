/* SPDX-License-Identifier: Apache-2.0
 * dijun_miocr_capi_bridge.c - OHOS musl C-ABI plugin (libdijun_miocr_capi_bridge.so)
 * bridging dijun_offline_ocr -> Bionic Sidecar worker (/vendor/bin/dijun_ocr_bionic_worker)
 * -> zero-JNI /odm/lib64/libocr_api.so + 3.69 MiB plaintext ocr_aio.
 *
 * Supported zero-resident local transports:
 *   1. Production OHOS (__OHOS__): strictly canonical Sidecar AF_UNIX SOCK_SEQPACKET
 *      + SO_PEERCRED + SCM_RIGHTS memfd on /dev/unix/socket/dijun/ocr.v1 (Layer-4
 *      on-demand socket activation by dijun_sidecar_init; absent socket -> Fail-Closed -1004)
 *   2. Host 3-mode harness (!__OHOS__): SOCK_SEQPACKET (DIJUN_OCR_SIDECAR_SOCK) or
 *      direct pipe spawn (DIJUN_OCR_WORKER_MODE=direct)
 *
 * Security & lifecycle invariants:
 *   - Zero resident daemon / zero background threads / zero network sockets
 *   - O_NOFOLLOW & canonical path validation; /data/local/tmp strictly rejected
 *   - Decoupled OHOS host vs Sidecar ocr_aio model paths via DIJUN_OCR_PLUGIN_CAP_REMOTE_MODEL
 *   - Dual parent+child setpgid + kill(-pgid, SIGKILL) + PR_SET_PDEATHSIG + waitpid reaping
 *   - Caller timeout_ms propagated end-to-end via dijun_ocr_plugin_configure_v1
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_ocr_aio.h"
#include "dijun_ocr_worker_proto.h"
#include "dijun_offline_ocr.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

#define BRIDGE_DEFAULT_WORKER_BIN   "/vendor/bin/dijun_ocr_bionic_worker"
#define BRIDGE_DEFAULT_API_LIB      "/odm/lib64/libocr_api.so"
#define BRIDGE_DEFAULT_AIO_MODEL    "/odm/etc/camera/ocr_aio"
#define BRIDGE_DEFAULT_CACHE_DIR    "/data/vendor/dijun/ocr_cache"
#define BRIDGE_SEQPACKET_CHUNK_BYTES 32768U

enum bridge_transport_mode {
    BRIDGE_MODE_SEQPACKET = 0,
#if !defined(__OHOS__)
    BRIDGE_MODE_DIRECT = 1,
#endif
};

struct bridge_ctx {
    enum bridge_transport_mode mode;
    char sock_path[256];
    char worker_bin[512];
    char api_lib_path[512];
    char api_sha256[65];
    char host_model_path[512];    /* empty when model validation is delegated to Sidecar */
    char sidecar_model_path[512]; /* exact path visible inside Sidecar worker */
    char cache_dir[512];
    uint32_t timeout_ms;
    int has_env_timeout;
    int in_isolated_pgroup;
};

static uint64_t bridge_mono_ms(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void bridge_copy_str(char *dst, size_t cap, const char *src)
{
    if (dst == NULL || cap == 0U) return;
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1U;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static int path_has_safe_chars(const char *p)
{
    if (!dijun_ocr_path_is_safe(p)) return 0;
    for (const unsigned char *s = (const unsigned char *)p; *s != '\0'; ++s) {
        if (*s <= 0x20U || *s >= 0x7FU) return 0;
    }
    return 1;
}

static int is_forbidden_tmp_staging_path(const char *p)
{
    return (strncmp(p, "/data/local/tmp", 15U) == 0 &&
            (p[15] == '\0' || p[15] == '/')) ? 1 : 0;
}

#if defined(__OHOS__)
static int env_path_prefix_allowed_ohos(const char *p)
{
    return (strncmp(p, "/vendor/", 8U) == 0 ||
            strncmp(p, "/odm/", 5U) == 0 ||
            strncmp(p, "/data/vendor/dijun/", 19U) == 0 ||
            strncmp(p, "/dev/unix/socket/dijun/", 23U) == 0) ? 1 : 0;
}
#endif

static int validate_env_path(const char *val)
{
    if (!path_has_safe_chars(val)) {
        return 0;
    }
    if (is_forbidden_tmp_staging_path(val)) {
        return 0;
    }
#if defined(__OHOS__)
    if (!env_path_prefix_allowed_ohos(val)) {
        return 0;
    }
#endif
    return 1;
}

static int is_valid_sha256_hex(const char *s)
{
    if (s == NULL || strlen(s) != DIJUN_OCR_SHA256_HEX_LEN) return 0;
    for (size_t i = 0U; i < DIJUN_OCR_SHA256_HEX_LEN; ++i) {
        if (!isxdigit((unsigned char)s[i])) return 0;
    }
    return 1;
}

#if !defined(__OHOS__)
static int verify_regular_file(const char *path, int want_exec, int missing_err)
{
    if (!path_has_safe_chars(path) || is_forbidden_tmp_staging_path(path)) {
        return DIJUN_OCR_ERR_UNSAFE_PATH;
    }
    struct stat lst;
    memset(&lst, 0, sizeof(lst));
    if (lstat(path, &lst) != 0) {
        return (errno == ENOENT || errno == ENOTDIR) ? missing_err : DIJUN_OCR_ERR_IO_ERROR;
    }
    if (S_ISLNK(lst.st_mode) || !S_ISREG(lst.st_mode)) {
        return DIJUN_OCR_ERR_UNSAFE_PATH;
    }
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ELOOP) return DIJUN_OCR_ERR_UNSAFE_PATH;
        if (errno == ENOENT || errno == ENOTDIR) return missing_err;
        return DIJUN_OCR_ERR_IO_ERROR;
    }
    struct stat fst;
    memset(&fst, 0, sizeof(fst));
    int ok = (fstat(fd, &fst) == 0 && S_ISREG(fst.st_mode) &&
              fst.st_ino == lst.st_ino && fst.st_dev == lst.st_dev);
    close(fd);
    if (!ok) {
        return DIJUN_OCR_ERR_UNSAFE_PATH;
    }
    if (want_exec && access(path, X_OK) != 0) {
        return missing_err;
    }
    return DIJUN_OCR_OK;
}
#endif

static int verify_unix_socket_file(const char *path)
{
    if (!validate_env_path(path)) {
        return DIJUN_OCR_ERR_UNSAFE_PATH;
    }
    struct stat lst;
    memset(&lst, 0, sizeof(lst));
    if (lstat(path, &lst) != 0) {
        return (errno == ENOENT || errno == ENOTDIR) ? DIJUN_OCR_ERR_MISSING_LIB
                                                     : DIJUN_OCR_ERR_IO_ERROR;
    }
    if (S_ISLNK(lst.st_mode) || !S_ISSOCK(lst.st_mode)) {
        return DIJUN_OCR_ERR_UNSAFE_PATH;
    }
    return DIJUN_OCR_OK;
}

static int ends_with(const char *s, const char *suffix)
{
    size_t sl = strlen(s);
    size_t fl = strlen(suffix);
    return (sl >= fl && strcmp(s + (sl - fl), suffix) == 0) ? 1 : 0;
}

static int is_sidecar_only_path(const char *p)
{
    return (p != NULL && strncmp(p, "/odm/", 5U) == 0) ? 1 : 0;
}

static int append_ocr_aio_if_needed(char *dst, size_t cap, const char *dir_or_file)
{
    if (ends_with(dir_or_file, "/ocr_aio")) {
        bridge_copy_str(dst, cap, dir_or_file);
        return 0;
    }
    int n = snprintf(dst, cap, "%s/ocr_aio", dir_or_file);
    return (n > 0 && (size_t)n < cap) ? 0 : -1;
}

static const char *bridge_get_version(void)
{
    return "V0.1.40-240607-plan1";
}

static int check_cancelled(const volatile int *cancel_flag)
{
    return (cancel_flag != NULL && __atomic_load_n(cancel_flag, __ATOMIC_ACQUIRE) != 0) ? 1 : 0;
}

static int bridge_create_memfd_pixels(const uint8_t *data, size_t len)
{
#ifdef SYS_memfd_create
    int fd = (int)syscall(SYS_memfd_create, "dijun_ocr_px", (unsigned int)MFD_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    size_t off = 0U;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        if (w == 0) {
            close(fd);
            return -1;
        }
        off += (size_t)w;
    }
    if (lseek(fd, 0, SEEK_SET) != 0) {
        close(fd);
        return -1;
    }
    return fd;
#else
    (void)data;
    (void)len;
    return -1;
#endif
}

static int connect_seqpacket_deadline(const char *sock_path, uint64_t deadline,
                                      const volatile int *cancel_flag, int *out_fd)
{
    *out_fd = -1;
    int vrc = verify_unix_socket_file(sock_path);
    if (vrc != DIJUN_OCR_OK) {
        return vrc;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    if (strlen(sock_path) >= sizeof(addr.sun_path)) {
        return DIJUN_OCR_ERR_UNSAFE_PATH;
    }
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) {
        return DIJUN_OCR_ERR_IO_ERROR;
    }
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, sock_path, strlen(sock_path) + 1U);
    int rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    if (rc != 0) {
        if (errno != EINPROGRESS && errno != EAGAIN) {
            int e = errno;
            close(fd);
            return (e == ENOENT) ? DIJUN_OCR_ERR_MISSING_LIB : DIJUN_OCR_ERR_IO_ERROR;
        }
        for (;;) {
            if (check_cancelled(cancel_flag)) {
                close(fd);
                return DIJUN_OCR_ERR_TIMEOUT;
            }
            uint64_t now = bridge_mono_ms();
            if (now >= deadline) {
                close(fd);
                return DIJUN_OCR_ERR_TIMEOUT;
            }
            int wait_ms = (int)(deadline - now);
            if (wait_ms > 25) wait_ms = 25;
            struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
            int pr = poll(&pfd, 1, wait_ms);
            if (pr < 0) {
                if (errno == EINTR) continue;
                close(fd);
                return DIJUN_OCR_ERR_IO_ERROR;
            }
            if (pr == 0) continue;
            int so_err = 0;
            socklen_t slen = sizeof(so_err);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
                close(fd);
                return DIJUN_OCR_ERR_IO_ERROR;
            }
            break;
        }
    }
    *out_fd = fd;
    return DIJUN_OCR_OK;
}

static int send_seqpacket_msg_deadline(int fd, const void *buf, size_t len, int attach_fd,
                                       uint64_t deadline, const volatile int *cancel_flag)
{
    for (;;) {
        if (check_cancelled(cancel_flag)) return DIJUN_OCR_ERR_TIMEOUT;
        uint64_t now = bridge_mono_ms();
        if (now >= deadline) return DIJUN_OCR_ERR_TIMEOUT;
        int wait_ms = (int)(deadline - now);
        if (wait_ms > 25) wait_ms = 25;
        struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
        int pr = poll(&pfd, 1, wait_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            return DIJUN_OCR_ERR_IO_ERROR;
        }
        if (pr == 0) continue;
        if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
            return DIJUN_OCR_ERR_IO_ERROR;
        }

        struct iovec iov = { .iov_base = (void *)buf, .iov_len = len };
        union {
            struct cmsghdr align;
            uint8_t data[CMSG_SPACE(sizeof(int))];
        } cbuf;
        struct msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        if (attach_fd >= 0) {
            memset(&cbuf, 0, sizeof(cbuf));
            msg.msg_control = cbuf.data;
            msg.msg_controllen = sizeof(cbuf.data);
            struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
            cm->cmsg_level = SOL_SOCKET;
            cm->cmsg_type = SCM_RIGHTS;
            cm->cmsg_len = CMSG_LEN(sizeof(int));
            memcpy(CMSG_DATA(cm), &attach_fd, sizeof(int));
        }
        ssize_t w = sendmsg(fd, &msg, MSG_EOR | MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            return DIJUN_OCR_ERR_IO_ERROR;
        }
        return ((size_t)w == len) ? DIJUN_OCR_OK : DIJUN_OCR_ERR_IO_ERROR;
    }
}

static int recv_seqpacket_packet_deadline(int fd, void *buf, size_t max_len,
                                          uint64_t deadline, const volatile int *cancel_flag,
                                          size_t *out_len)
{
    *out_len = 0U;
    for (;;) {
        if (check_cancelled(cancel_flag)) return DIJUN_OCR_ERR_TIMEOUT;
        uint64_t now = bridge_mono_ms();
        if (now >= deadline) return DIJUN_OCR_ERR_TIMEOUT;
        int wait_ms = (int)(deadline - now);
        if (wait_ms > 25) wait_ms = 25;
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, wait_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            return DIJUN_OCR_ERR_IO_ERROR;
        }
        if (pr == 0) continue;
        ssize_t r = recv(fd, buf, max_len, 0);
        if (r < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            if (errno == ECONNRESET) {
                /* On Linux AF_UNIX SOCK_SEQPACKET, if peer closed cfd with unread request
                 * bytes after sending a structured error reply (e.g. SO_PEERCRED -1009),
                 * the first recv() clears sk_err=ECONNRESET while the reply remains queued. */
                ssize_t r2 = recv(fd, buf, max_len, MSG_DONTWAIT);
                if (r2 > 0) {
                    *out_len = (size_t)r2;
                    return DIJUN_OCR_OK;
                }
            }
            return DIJUN_OCR_ERR_IO_ERROR;
        }
        if (r == 0) return DIJUN_OCR_ERR_IO_ERROR;
        *out_len = (size_t)r;
        return DIJUN_OCR_OK;
    }
}

static void copy_wire_blocks_to_plugin(const struct dijun_ocr_wire_block *wblks,
                                       uint32_t block_count,
                                       struct dijun_ocr_plugin_block *out_blocks,
                                       size_t max_blocks,
                                       size_t *out_count)
{
    size_t copy_n = (block_count < max_blocks) ? block_count : max_blocks;
    for (size_t i = 0U; i < copy_n; ++i) {
        memset(&out_blocks[i], 0, sizeof(out_blocks[i]));
        size_t tlen = wblks[i].text_len;
        if (tlen >= sizeof(out_blocks[i].text)) {
            tlen = sizeof(out_blocks[i].text) - 1U;
        }
        memcpy(out_blocks[i].text, wblks[i].text, tlen);
        out_blocks[i].text[tlen] = '\0';
        out_blocks[i].confidence = wblks[i].confidence;
        out_blocks[i].x = wblks[i].x;
        out_blocks[i].y = wblks[i].y;
        out_blocks[i].w = wblks[i].w;
        out_blocks[i].h = wblks[i].h;
        memcpy(out_blocks[i].quad, wblks[i].quad, sizeof(out_blocks[i].quad));
        out_blocks[i].line_index = wblks[i].line_index;
        out_blocks[i].paragraph_index = wblks[i].paragraph_index;
    }
    *out_count = copy_n;
}

static int bridge_recognize_seqpacket(const struct bridge_ctx *ctx,
                                      const struct dijun_ocr_image_view *img,
                                      const volatile int *cancel_flag,
                                      struct dijun_ocr_plugin_block *out_blocks,
                                      size_t max_blocks,
                                      size_t *out_count)
{
    uint64_t deadline = bridge_mono_ms() + (uint64_t)ctx->timeout_ms;
    int sfd = -1;
    int crc = connect_seqpacket_deadline(ctx->sock_path, deadline, cancel_flag, &sfd);
    if (crc != DIJUN_OCR_OK) {
        return crc;
    }

    int mem_fd = bridge_create_memfd_pixels(img->data, img->data_len);
    struct dijun_ocr_wire_req_hdr req;
    memset(&req, 0, sizeof(req));
    req.magic = DIJUN_OCR_PROTO_MAGIC;
    req.version = DIJUN_OCR_PROTO_VERSION;
    req.msg_type = DIJUN_OCR_MSG_RECOGNIZE_REQ;
    req.width = img->width;
    req.height = img->height;
    req.stride_bytes = img->stride_bytes;
    req.pixel_format = (uint32_t)img->format;
    req.flags = DIJUN_OCR_REQ_FLAG_DO_ORIENTATION |
                ((mem_fd >= 0) ? DIJUN_OCR_REQ_FLAG_PIXELS_MEMFD : 0U);
    req.payload_bytes = (uint32_t)img->data_len;

    int src = send_seqpacket_msg_deadline(sfd, &req, sizeof(req), mem_fd, deadline, cancel_flag);
    if (mem_fd >= 0) {
        close(mem_fd);
    }
    if (src != DIJUN_OCR_OK) {
        /* If worker rejected peer immediately (e.g. SO_PEERCRED -> -1009) and closed cfd
         * before sendmsg completed, the structured error reply is already queued on sfd. */
        if (src != DIJUN_OCR_ERR_TIMEOUT) {
            struct dijun_ocr_wire_resp_hdr early_resp;
            memset(&early_resp, 0, sizeof(early_resp));
            ssize_t er = recv(sfd, &early_resp, sizeof(early_resp), MSG_DONTWAIT);
            if (er == (ssize_t)sizeof(early_resp) &&
                early_resp.magic == DIJUN_OCR_PROTO_MAGIC &&
                early_resp.version == DIJUN_OCR_PROTO_VERSION &&
                early_resp.msg_type == DIJUN_OCR_MSG_RECOGNIZE_RESP &&
                early_resp.status_code != DIJUN_OCR_OK) {
                close(sfd);
                return early_resp.status_code;
            }
        }
        close(sfd);
        return src;
    }

    if ((req.flags & DIJUN_OCR_REQ_FLAG_PIXELS_MEMFD) == 0U) {
        size_t off = 0U;
        while (off < img->data_len) {
            size_t chunk = img->data_len - off;
            if (chunk > BRIDGE_SEQPACKET_CHUNK_BYTES) chunk = BRIDGE_SEQPACKET_CHUNK_BYTES;
            src = send_seqpacket_msg_deadline(sfd, img->data + off, chunk, -1, deadline, cancel_flag);
            if (src != DIJUN_OCR_OK) {
                close(sfd);
                return src;
            }
            off += chunk;
        }
    }

    struct dijun_ocr_wire_resp_hdr resp;
    memset(&resp, 0, sizeof(resp));
    size_t rlen = 0U;
    int hrc = recv_seqpacket_packet_deadline(sfd, &resp, sizeof(resp), deadline, cancel_flag, &rlen);
    if (hrc != DIJUN_OCR_OK) {
        close(sfd);
        return hrc;
    }
    if (rlen != sizeof(resp) || resp.magic != DIJUN_OCR_PROTO_MAGIC ||
        resp.version != DIJUN_OCR_PROTO_VERSION ||
        resp.msg_type != DIJUN_OCR_MSG_RECOGNIZE_RESP) {
        close(sfd);
        return DIJUN_OCR_ERR_IO_ERROR;
    }
    if (resp.status_code != DIJUN_OCR_OK) {
        close(sfd);
        return resp.status_code;
    }
    if (resp.block_count > DIJUN_OCR_WIRE_MAX_BLOCKS ||
        resp.payload_bytes != resp.block_count * (uint32_t)sizeof(struct dijun_ocr_wire_block)) {
        close(sfd);
        return DIJUN_OCR_ERR_IO_ERROR;
    }
    if (resp.block_count == 0U) {
        *out_count = 0U;
        close(sfd);
        return DIJUN_OCR_OK;
    }

    struct dijun_ocr_wire_block *wblks =
        (struct dijun_ocr_wire_block *)malloc(resp.payload_bytes);
    if (wblks == NULL) {
        close(sfd);
        return DIJUN_OCR_ERR_NOMEM;
    }

    uint32_t got_blks = 0U;
    int final_rc = DIJUN_OCR_OK;
    while (got_blks < resp.block_count) {
        uint32_t rem = resp.block_count - got_blks;
        if (rem > DIJUN_OCR_SEQPACKET_CHUNK_BLOCKS) rem = DIJUN_OCR_SEQPACKET_CHUNK_BLOCKS;
        size_t need = (size_t)rem * sizeof(struct dijun_ocr_wire_block);
        size_t pkt_len = 0U;
        int brc = recv_seqpacket_packet_deadline(sfd, wblks + got_blks, need,
                                                 deadline, cancel_flag, &pkt_len);
        if (brc != DIJUN_OCR_OK) {
            final_rc = brc;
            break;
        }
        if (pkt_len != need) {
            final_rc = DIJUN_OCR_ERR_IO_ERROR;
            break;
        }
        got_blks += rem;
    }

    if (final_rc == DIJUN_OCR_OK) {
        copy_wire_blocks_to_plugin(wblks, resp.block_count, out_blocks, max_blocks, out_count);
    }
    free(wblks);
    close(sfd);
    return final_rc;
}

static void *bridge_init(const char *cache_dir, const char *model_dir, int *out_rc)
{
    if (out_rc != NULL) *out_rc = DIJUN_OCR_ERR_BACKEND_ERROR;

    struct bridge_ctx *ctx = (struct bridge_ctx *)calloc(1U, sizeof(*ctx));
    if (ctx == NULL) {
        if (out_rc != NULL) *out_rc = DIJUN_OCR_ERR_NOMEM;
        return NULL;
    }

    const char *env_sock = getenv("DIJUN_OCR_SIDECAR_SOCK");
#if !defined(__OHOS__)
    const char *env_mode = getenv("DIJUN_OCR_WORKER_MODE");
#endif
    const char *env_worker = getenv("DIJUN_OCR_WORKER_BIN");
    const char *env_api_lib = getenv("DIJUN_OCR_API_LIB");
    const char *env_api_sha = getenv("DIJUN_OCR_API_SHA256");
    const char *env_model = getenv("DIJUN_OCR_AIO_MODEL");
    const char *env_sidecar_model = getenv("DIJUN_OCR_SIDECAR_AIO_MODEL");
    const char *env_timeout = getenv("DIJUN_OCR_TIMEOUT_MS");

    /* 1. Transport selection:
     *    - On __OHOS__: strictly Layer-4 Sidecar SOCK_SEQPACKET (/dev/unix/socket/dijun/ocr.v1
     *      or validated DIJUN_OCR_SIDECAR_SOCK). Missing socket fails closed (-1004).
     *    - On non-OHOS host: SOCK_SEQPACKET when DIJUN_OCR_SIDECAR_SOCK is set (or
     *      DIJUN_OCR_WORKER_MODE=seqpacket), else direct pipe harness. */
    if (env_sock != NULL && env_sock[0] != '\0') {
        if (strcmp(env_sock, "none") == 0 || strcmp(env_sock, "off") == 0) {
#if defined(__OHOS__)
            free(ctx);
            if (out_rc != NULL) *out_rc = DIJUN_OCR_ERR_MISSING_LIB;
            return NULL;
#else
            ctx->mode = BRIDGE_MODE_DIRECT;
#endif
        } else {
            if (!validate_env_path(env_sock)) {
                free(ctx);
                if (out_rc != NULL) *out_rc = DIJUN_OCR_ERR_UNSAFE_PATH;
                return NULL;
            }
            bridge_copy_str(ctx->sock_path, sizeof(ctx->sock_path), env_sock);
            ctx->mode = BRIDGE_MODE_SEQPACKET;
        }
    } else {
#if defined(__OHOS__)
        bridge_copy_str(ctx->sock_path, sizeof(ctx->sock_path), DIJUN_OCR_DEFAULT_SIDECAR_SOCK);
        ctx->mode = BRIDGE_MODE_SEQPACKET;
#else
        if (env_mode != NULL && strcmp(env_mode, "seqpacket") == 0) {
            bridge_copy_str(ctx->sock_path, sizeof(ctx->sock_path), DIJUN_OCR_DEFAULT_SIDECAR_SOCK);
            ctx->mode = BRIDGE_MODE_SEQPACKET;
        } else {
            ctx->mode = BRIDGE_MODE_DIRECT;
        }
#endif
    }

    /* 2. Worker binary path (aligned to Sidecar ld.config.txt dir.vendor = /vendor/bin/) */
    if (env_worker != NULL && env_worker[0] != '\0') {
        if (!validate_env_path(env_worker)) {
            free(ctx);
            if (out_rc != NULL) *out_rc = DIJUN_OCR_ERR_UNSAFE_PATH;
            return NULL;
        }
        bridge_copy_str(ctx->worker_bin, sizeof(ctx->worker_bin), env_worker);
    } else {
        bridge_copy_str(ctx->worker_bin, sizeof(ctx->worker_bin), BRIDGE_DEFAULT_WORKER_BIN);
    }

    /* 3. libocr_api.so path + optional SHA-256 */
    if (env_api_lib != NULL && env_api_lib[0] != '\0') {
        if (!validate_env_path(env_api_lib)) {
            free(ctx);
            if (out_rc != NULL) *out_rc = DIJUN_OCR_ERR_UNSAFE_PATH;
            return NULL;
        }
        bridge_copy_str(ctx->api_lib_path, sizeof(ctx->api_lib_path), env_api_lib);
    } else {
        bridge_copy_str(ctx->api_lib_path, sizeof(ctx->api_lib_path), BRIDGE_DEFAULT_API_LIB);
    }
    if (env_api_sha != NULL && env_api_sha[0] != '\0') {
        if (!is_valid_sha256_hex(env_api_sha)) {
            free(ctx);
            if (out_rc != NULL) *out_rc = DIJUN_OCR_ERR_BAD_INPUT;
            return NULL;
        }
        bridge_copy_str(ctx->api_sha256, sizeof(ctx->api_sha256), env_api_sha);
    }

    /* 4. Decoupled OHOS host vs Sidecar ocr_aio model paths (P0-2 & P0-3 fix):
     *    - When using Sidecar SEQPACKET and caller uses default model_dir (NULL, empty,
     *      DIJUN_OCR_DEFAULT_MODEL_DIR, or Sidecar-only /odm/...), skip OHOS host stat so
     *      Sidecar worker validates ocr_aio authoritatively (returning -1005 if absent).
     *    - When caller explicitly supplies a non-default local model_dir or DIJUN_OCR_AIO_MODEL,
     *      validate it strictly Fail-Closed on host before dispatch. */
    if (env_model != NULL && env_model[0] != '\0') {
        if (!validate_env_path(env_model)) {
            free(ctx);
            if (out_rc != NULL) *out_rc = DIJUN_OCR_ERR_UNSAFE_PATH;
            return NULL;
        }
        if (!is_sidecar_only_path(env_model)) {
            bridge_copy_str(ctx->host_model_path, sizeof(ctx->host_model_path), env_model);
        }
        bridge_copy_str(ctx->sidecar_model_path, sizeof(ctx->sidecar_model_path), env_model);
    } else if (model_dir != NULL && model_dir[0] != '\0') {
        if (!path_has_safe_chars(model_dir) || is_forbidden_tmp_staging_path(model_dir)) {
            free(ctx);
            if (out_rc != NULL) *out_rc = DIJUN_OCR_ERR_UNSAFE_PATH;
            return NULL;
        }
        if (ctx->mode == BRIDGE_MODE_SEQPACKET &&
            strcmp(model_dir, DIJUN_OCR_DEFAULT_MODEL_DIR) == 0) {
            ctx->host_model_path[0] = '\0';
            bridge_copy_str(ctx->sidecar_model_path, sizeof(ctx->sidecar_model_path),
                            BRIDGE_DEFAULT_AIO_MODEL);
        } else {
            char resolved[512];
            if (append_ocr_aio_if_needed(resolved, sizeof(resolved), model_dir) != 0) {
                free(ctx);
                if (out_rc != NULL) *out_rc = DIJUN_OCR_ERR_UNSAFE_PATH;
                return NULL;
            }
            if (is_sidecar_only_path(resolved)) {
                ctx->host_model_path[0] = '\0';
                bridge_copy_str(ctx->sidecar_model_path, sizeof(ctx->sidecar_model_path), resolved);
            } else {
                bridge_copy_str(ctx->host_model_path, sizeof(ctx->host_model_path), resolved);
                bridge_copy_str(ctx->sidecar_model_path, sizeof(ctx->sidecar_model_path), resolved);
            }
        }
    } else {
        ctx->host_model_path[0] = '\0';
        bridge_copy_str(ctx->sidecar_model_path, sizeof(ctx->sidecar_model_path),
                        BRIDGE_DEFAULT_AIO_MODEL);
    }

    if (env_sidecar_model != NULL && env_sidecar_model[0] != '\0') {
        if (!validate_env_path(env_sidecar_model)) {
            free(ctx);
            if (out_rc != NULL) *out_rc = DIJUN_OCR_ERR_UNSAFE_PATH;
            return NULL;
        }
        bridge_copy_str(ctx->sidecar_model_path, sizeof(ctx->sidecar_model_path), env_sidecar_model);
    }

    /* 5. Cache directory */
    if (cache_dir != NULL && cache_dir[0] != '\0') {
        if (!path_has_safe_chars(cache_dir) || is_forbidden_tmp_staging_path(cache_dir)) {
            free(ctx);
            if (out_rc != NULL) *out_rc = DIJUN_OCR_ERR_UNSAFE_PATH;
            return NULL;
        }
        bridge_copy_str(ctx->cache_dir, sizeof(ctx->cache_dir), cache_dir);
    } else {
        bridge_copy_str(ctx->cache_dir, sizeof(ctx->cache_dir), BRIDGE_DEFAULT_CACHE_DIR);
    }

    /* 6. Timeout configuration (further tightened by dijun_ocr_plugin_configure_v1) */
    uint32_t to = DIJUN_OCR_DEFAULT_TIMEOUT_MS;
    if (env_timeout != NULL && env_timeout[0] != '\0') {
        unsigned long v = strtoul(env_timeout, NULL, 10);
        if (v >= DIJUN_OCR_MIN_TIMEOUT_MS && v <= DIJUN_OCR_MAX_TIMEOUT_MS) {
            to = (uint32_t)v;
            ctx->has_env_timeout = 1;
        }
    }
    ctx->timeout_ms = to;

    /* 7. Fail-Closed preflight checks */
    if (ctx->mode == BRIDGE_MODE_SEQPACKET) {
        int src = verify_unix_socket_file(ctx->sock_path);
        if (src != DIJUN_OCR_OK) {
            free(ctx);
            if (out_rc != NULL) *out_rc = src;
            return NULL;
        }
        if (ctx->host_model_path[0] != '\0') {
            int mrc = dijun_ocr_aio_validate_file(ctx->host_model_path, NULL);
            if (mrc != DIJUN_OCR_OK) {
                free(ctx);
                if (out_rc != NULL) *out_rc = mrc;
                return NULL;
            }
        }
#if !defined(__OHOS__)
    } else {
        int wrc = verify_regular_file(ctx->worker_bin, 1, DIJUN_OCR_ERR_MISSING_LIB);
        if (wrc != DIJUN_OCR_OK) {
            free(ctx);
            if (out_rc != NULL) *out_rc = wrc;
            return NULL;
        }
        int arc = verify_regular_file(ctx->api_lib_path, 0, DIJUN_OCR_ERR_MISSING_LIB);
        if (arc != DIJUN_OCR_OK) {
            free(ctx);
            if (out_rc != NULL) *out_rc = arc;
            return NULL;
        }
        const char *mpath = ctx->host_model_path[0] ? ctx->host_model_path : ctx->sidecar_model_path;
        int mrc = dijun_ocr_aio_validate_file(mpath, NULL);
        if (mrc != DIJUN_OCR_OK) {
            free(ctx);
            if (out_rc != NULL) *out_rc = mrc;
            return NULL;
        }
#endif
    }

    if (out_rc != NULL) *out_rc = DIJUN_OCR_OK;
    return ctx;
}

__attribute__((visibility("default")))
void dijun_ocr_plugin_configure_v1(void *handle, uint32_t timeout_ms, int in_isolated_pgroup)
{
    struct bridge_ctx *ctx = (struct bridge_ctx *)handle;
    if (ctx == NULL) return;
    if (timeout_ms >= DIJUN_OCR_MIN_TIMEOUT_MS && timeout_ms <= DIJUN_OCR_MAX_TIMEOUT_MS) {
        if (!ctx->has_env_timeout || timeout_ms < ctx->timeout_ms) {
            ctx->timeout_ms = timeout_ms;
        }
    }
    ctx->in_isolated_pgroup = in_isolated_pgroup ? 1 : 0;
}

#if !defined(__OHOS__)
static int write_all_deadline_nosigpipe(int fd, const void *buf, size_t len,
                                        uint64_t deadline, const volatile int *cancel_flag,
                                        int *out_timeout)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0U;
    *out_timeout = 0;

    sigset_t pipe_set, old_set;
    sigemptyset(&pipe_set);
    sigaddset(&pipe_set, SIGPIPE);
    int masked = (pthread_sigmask(SIG_BLOCK, &pipe_set, &old_set) == 0);
    int already_blocked = (masked && sigismember(&old_set, SIGPIPE) == 1);

    int rc = 0;
    while (off < len) {
        if (check_cancelled(cancel_flag)) {
            *out_timeout = 1;
            rc = -ETIMEDOUT;
            break;
        }
        uint64_t now = bridge_mono_ms();
        if (now >= deadline) {
            *out_timeout = 1;
            rc = -ETIMEDOUT;
            break;
        }
        int wait_ms = (int)(deadline - now);
        if (wait_ms > 25) wait_ms = 25;
        struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
        int pr = poll(&pfd, 1, wait_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            rc = -EIO;
            break;
        }
        if (pr == 0) continue;
        if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
            rc = -EPIPE;
            break;
        }
        ssize_t w = write(fd, p + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) continue;
            rc = (errno == EPIPE) ? -EPIPE : -EIO;
            break;
        }
        if (w == 0) {
            rc = -EPIPE;
            break;
        }
        off += (size_t)w;
    }

    if (masked && !already_blocked) {
        if (rc == -EPIPE) {
            struct timespec zero_ts = { .tv_sec = 0, .tv_nsec = 0 };
            (void)sigtimedwait(&pipe_set, NULL, &zero_ts);
        }
        (void)pthread_sigmask(SIG_SETMASK, &old_set, NULL);
    }
    return rc;
}

static int read_exact_deadline_cancel(int fd, void *buf, size_t len,
                                      uint64_t deadline, const volatile int *cancel_flag,
                                      int *out_timeout)
{
    uint8_t *dst = (uint8_t *)buf;
    size_t got = 0U;
    *out_timeout = 0;
    while (got < len) {
        if (check_cancelled(cancel_flag)) {
            *out_timeout = 1;
            return -ETIMEDOUT;
        }
        uint64_t now = bridge_mono_ms();
        if (now >= deadline) {
            *out_timeout = 1;
            return -ETIMEDOUT;
        }
        int wait_ms = (int)(deadline - now);
        if (wait_ms > 25) wait_ms = 25;
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, wait_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            return -EIO;
        }
        if (pr == 0) continue;
        ssize_t r = read(fd, dst + got, len - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) continue;
            return -EIO;
        }
        if (r == 0) {
            return -EPIPE;
        }
        got += (size_t)r;
    }
    return 0;
}

static void kill_and_reap_child(pid_t pid, int own_pgroup, int immediate_kill)
{
    if (pid <= 1) return;
    int wst = 0;
    if (!immediate_kill) {
        uint64_t grace_end = bridge_mono_ms() + 200ULL;
        for (;;) {
            pid_t r = waitpid(pid, &wst, WNOHANG);
            if (r == pid || (r < 0 && errno == ECHILD)) {
                return;
            }
            if (bridge_mono_ms() >= grace_end) {
                break;
            }
            struct pollfd dummy = { .fd = -1, .events = 0, .revents = 0 };
            (void)poll(&dummy, 0, 5);
        }
    }
    if (own_pgroup) {
        (void)kill(-pid, SIGKILL);
    }
    (void)kill(pid, SIGKILL);
    while (waitpid(pid, &wst, 0) < 0 && errno == EINTR) {
    }
}
#endif

static int bridge_recognize(void *handle,
                            const struct dijun_ocr_image_view *img,
                            const volatile int *cancel_flag,
                            struct dijun_ocr_plugin_block *out_blocks,
                            size_t max_blocks,
                            size_t *out_count)
{
    struct bridge_ctx *ctx = (struct bridge_ctx *)handle;
    if (ctx == NULL || img == NULL || out_blocks == NULL || out_count == NULL) {
        return DIJUN_OCR_ERR_BAD_INPUT;
    }
    *out_count = 0U;

    int vrc = dijun_ocr_validate_image_view(img);
    if (vrc != DIJUN_OCR_OK) {
        return vrc;
    }
    if (check_cancelled(cancel_flag)) {
        return DIJUN_OCR_ERR_TIMEOUT;
    }

    if (ctx->mode == BRIDGE_MODE_SEQPACKET) {
        return bridge_recognize_seqpacket(ctx, img, cancel_flag, out_blocks, max_blocks, out_count);
    }
#if defined(__OHOS__)
    return DIJUN_OCR_ERR_MISSING_LIB;
#else
    int to_child[2] = { -1, -1 };
    int from_child[2] = { -1, -1 };
    if (pipe2(to_child, O_CLOEXEC) != 0) {
        return DIJUN_OCR_ERR_IO_ERROR;
    }
    if (pipe2(from_child, O_CLOEXEC) != 0) {
        close(to_child[0]);
        close(to_child[1]);
        return DIJUN_OCR_ERR_IO_ERROR;
    }

    /* Prepare argv before fork so child only runs async-signal-safe calls */
    char to_buf[16];
    snprintf(to_buf, sizeof(to_buf), "%u", ctx->timeout_ms);
    const char *exec_prog = ctx->worker_bin;
    char *argv[18];
    size_t ac = 0U;
    argv[ac++] = ctx->worker_bin;
    argv[ac++] = (char *)"--oneshot";
    argv[ac++] = (char *)"--timeout-ms";
    argv[ac++] = to_buf;
    argv[ac++] = (char *)"--lib";
    argv[ac++] = ctx->api_lib_path;
    argv[ac++] = (char *)"--model";
    argv[ac++] = ctx->sidecar_model_path;
    argv[ac++] = (char *)"--cache-dir";
    argv[ac++] = ctx->cache_dir;
    if (ctx->api_sha256[0] != '\0') {
        argv[ac++] = (char *)"--sha256";
        argv[ac++] = ctx->api_sha256;
    }
    argv[ac] = NULL;

    int own_pgroup = !ctx->in_isolated_pgroup;
    pid_t parent_pid = getpid();
    pid_t pid = fork();
    if (pid < 0) {
        close(to_child[0]);
        close(to_child[1]);
        close(from_child[0]);
        close(from_child[1]);
        return DIJUN_OCR_ERR_IO_ERROR;
    }
    if (pid == 0) {
        if (own_pgroup) {
            (void)setpgid(0, 0);
        }
        (void)prctl(PR_SET_PDEATHSIG, SIGKILL);
        if (getppid() != parent_pid) {
            _exit(127);
        }
        if (dup2(to_child[0], STDIN_FILENO) != STDIN_FILENO ||
            dup2(from_child[1], STDOUT_FILENO) != STDOUT_FILENO) {
            _exit(126);
        }
        int dn = open("/dev/null", O_WRONLY | O_CLOEXEC);
        if (dn >= 0) {
            (void)dup2(dn, STDERR_FILENO);
            if (dn > STDERR_FILENO) close(dn);
        }
        if (to_child[0] > STDERR_FILENO) close(to_child[0]);
        if (to_child[1] > STDERR_FILENO) close(to_child[1]);
        if (from_child[0] > STDERR_FILENO) close(from_child[0]);
        if (from_child[1] > STDERR_FILENO) close(from_child[1]);
        execv(exec_prog, argv);
        _exit(127);
    }

    if (own_pgroup) {
        (void)setpgid(pid, pid);
    }
    close(to_child[0]);
    close(from_child[1]);
    (void)fcntl(to_child[1], F_SETFL, O_NONBLOCK);
    (void)fcntl(from_child[0], F_SETFL, O_NONBLOCK);

    uint64_t deadline = bridge_mono_ms() + (uint64_t)ctx->timeout_ms;
    int timed_out = 0;
    int final_rc = DIJUN_OCR_ERR_BACKEND_ERROR;

    struct dijun_ocr_wire_req_hdr req;
    memset(&req, 0, sizeof(req));
    req.magic = DIJUN_OCR_PROTO_MAGIC;
    req.version = DIJUN_OCR_PROTO_VERSION;
    req.msg_type = DIJUN_OCR_MSG_RECOGNIZE_REQ;
    req.width = img->width;
    req.height = img->height;
    req.stride_bytes = img->stride_bytes;
    req.pixel_format = (uint32_t)img->format;
    req.flags = DIJUN_OCR_REQ_FLAG_DO_ORIENTATION;
    req.payload_bytes = (uint32_t)img->data_len;

    int wrc = write_all_deadline_nosigpipe(to_child[1], &req, sizeof(req),
                                           deadline, cancel_flag, &timed_out);
    if (wrc == 0) {
        wrc = write_all_deadline_nosigpipe(to_child[1], img->data, img->data_len,
                                           deadline, cancel_flag, &timed_out);
    }
    close(to_child[1]);
    to_child[1] = -1;

    if (timed_out) {
        final_rc = DIJUN_OCR_ERR_TIMEOUT;
    } else if (wrc != 0 && wrc != -EPIPE) {
        final_rc = DIJUN_OCR_ERR_IO_ERROR;
    } else {
        struct dijun_ocr_wire_resp_hdr resp;
        memset(&resp, 0, sizeof(resp));
        int hrc = read_exact_deadline_cancel(from_child[0], &resp, sizeof(resp),
                                             deadline, cancel_flag, &timed_out);
        if (timed_out) {
            final_rc = DIJUN_OCR_ERR_TIMEOUT;
        } else if (hrc != 0) {
            final_rc = DIJUN_OCR_ERR_IO_ERROR;
        } else if (resp.magic != DIJUN_OCR_PROTO_MAGIC ||
                   resp.version != DIJUN_OCR_PROTO_VERSION ||
                   resp.msg_type != DIJUN_OCR_MSG_RECOGNIZE_RESP) {
            final_rc = DIJUN_OCR_ERR_IO_ERROR;
        } else if (resp.status_code != DIJUN_OCR_OK) {
            final_rc = resp.status_code;
        } else if (resp.block_count > DIJUN_OCR_WIRE_MAX_BLOCKS ||
                   resp.payload_bytes !=
                       resp.block_count * (uint32_t)sizeof(struct dijun_ocr_wire_block)) {
            final_rc = DIJUN_OCR_ERR_IO_ERROR;
        } else if (resp.block_count == 0U) {
            *out_count = 0U;
            final_rc = DIJUN_OCR_OK;
        } else {
            struct dijun_ocr_wire_block *wblks =
                (struct dijun_ocr_wire_block *)malloc(resp.payload_bytes);
            if (wblks == NULL) {
                final_rc = DIJUN_OCR_ERR_NOMEM;
            } else {
                int brc = read_exact_deadline_cancel(from_child[0], wblks, resp.payload_bytes,
                                                     deadline, cancel_flag, &timed_out);
                if (timed_out) {
                    final_rc = DIJUN_OCR_ERR_TIMEOUT;
                } else if (brc != 0) {
                    final_rc = DIJUN_OCR_ERR_IO_ERROR;
                } else {
                    copy_wire_blocks_to_plugin(wblks, resp.block_count, out_blocks, max_blocks,
                                               out_count);
                    final_rc = DIJUN_OCR_OK;
                }
                free(wblks);
            }
        }
    }

    close(from_child[0]);
    kill_and_reap_child(pid, own_pgroup, (final_rc == DIJUN_OCR_ERR_TIMEOUT) ? 1 : 0);
    return final_rc;
#endif
}

static void bridge_release(void *handle)
{
    free(handle);
}

static const struct dijun_ocr_plugin_api_v1 kPlan1BridgeApi = {
    .abi_version  = DIJUN_OCR_ABI_VERSION,
    .backend_name = "miocr_bionic_plan1",
    .get_version  = bridge_get_version,
    .init         = bridge_init,
    .recognize    = bridge_recognize,
    .release      = bridge_release,
};

__attribute__((visibility("default")))
const struct dijun_ocr_plugin_api_v1 *dijun_ocr_plugin_get_api_v1(void)
{
    return &kPlan1BridgeApi;
}

__attribute__((visibility("default")))
uint32_t dijun_ocr_plugin_get_caps_v1(void)
{
    return DIJUN_OCR_PLUGIN_CAP_REMOTE_MODEL;
}
