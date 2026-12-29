/* SPDX-License-Identifier: Apache-2.0
 * dijun_ir_v1_proto.c - Zero-polling short-connection UDS server & client for
 * /dev/unix/socket/dijun/ir.v1 (zero abort/assert/fchmod/chmod/emutls).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_ir_v1_proto.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

static pthread_mutex_t g_ir_umask_mu = PTHREAD_MUTEX_INITIALIZER;

static int set_sock_timeouts(int fd, int timeout_ms)
{
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    return 0;
}

static int read_exact(int fd, void *buf, size_t len)
{
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0U;
    while (got < len) {
        ssize_t r = recv(fd, p + got, len - got, 0);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        if (r == 0) {
            return -ECONNRESET;
        }
        got += (size_t)r;
    }
    return 0;
}

static int write_exact(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0U;
    while (sent < len) {
        ssize_t w = send(fd, p + sent, len - sent, MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        if (w == 0) {
            return -EPIPE;
        }
        sent += (size_t)w;
    }
    return 0;
}

bool dijun_ir_v1_peer_uid_allowed(uint32_t uid)
{
#ifdef DIJUN_HOST_TEST
    if (uid == (uint32_t)getuid()) {
        return true;
    }
#endif
    /* Allow root(0), Android/OHOS system(1000), shell(2000), consumerir_host(5201),
     * AnCo container mapped system/hal UIDs (100000..101000). */
    if (uid == 0U || uid == 1000U || uid == 2000U || uid == 5201U) {
        return true;
    }
    if (uid >= 100000U && uid <= 101000U) {
        return true;
    }
    return false;
}

int dijun_ir_v1_listen_open(const char *sock_path)
{
    const char *path = (sock_path != NULL && sock_path[0] != '\0')
                           ? sock_path
                           : DIJUN_IR_V1_SOCK_DEFAULT;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    if (strlen(path) >= sizeof(addr.sun_path)) {
        return -ENAMETOOLONG;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -errno;
    }

    (void)unlink(path);
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);

    /* Serialize process-global umask around bind() instead of chmod/fchmod so socket DAC is 0666 cleanly */
    pthread_mutex_lock(&g_ir_umask_mu);
    mode_t old_um = umask(0111);
    int brc = bind(fd, (struct sockaddr *)&addr, sizeof(addr));
    (void)umask(old_um);
    pthread_mutex_unlock(&g_ir_umask_mu);
    if (brc != 0) {
        int err = -errno;
        close(fd);
        return err;
    }

    if (listen(fd, 16) != 0) {
        int err = -errno;
        close(fd);
        (void)unlink(path);
        return err;
    }
    return fd;
}

int dijun_ir_v1_handle_client_fd(int client_fd)
{
    if (client_fd < 0) {
        return -EBADF;
    }
    set_sock_timeouts(client_fd, DIJUN_IR_V1_TIMEOUT_MS);

    struct ucred cred;
    socklen_t clen = sizeof(cred);
    memset(&cred, 0, sizeof(cred));
    if (getsockopt(client_fd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0 ||
        !dijun_ir_v1_peer_uid_allowed((uint32_t)cred.uid)) {
        struct dijun_ir_v1_resp_hdr rej;
        memset(&rej, 0, sizeof(rej));
        rej.magic = DIJUN_IR_V1_MAGIC;
        rej.version = DIJUN_IR_V1_VERSION;
        rej.status = -EACCES;
        (void)write_exact(client_fd, &rej, sizeof(rej));
        return -EACCES;
    }

    struct dijun_ir_v1_req_hdr req;
    int rrc = read_exact(client_fd, &req, sizeof(req));
    if (rrc != 0) {
        return rrc;
    }

    struct dijun_ir_v1_resp_hdr resp;
    memset(&resp, 0, sizeof(resp));
    resp.magic = DIJUN_IR_V1_MAGIC;
    resp.version = DIJUN_IR_V1_VERSION;
    resp.opcode = req.opcode;
    resp.seq_id = req.seq_id;

    if (req.magic != DIJUN_IR_V1_MAGIC || req.version != DIJUN_IR_V1_VERSION) {
        resp.status = -EPROTO;
        return write_exact(client_fd, &resp, sizeof(resp));
    }

    switch (req.opcode) {
        case DIJUN_IR_OP_PING: {
            resp.status = 0;
            resp.payload_bytes = 0U;
            return write_exact(client_fd, &resp, sizeof(resp));
        }

        case DIJUN_IR_OP_GET_CARRIER_FREQ: {
            struct dijun_ir_freq_range ranges[DIJUN_IR_V1_MAX_FREQS];
            int n = dijun_ir_get_carrier_freqs(DIJUN_IR_V1_MAX_FREQS, ranges);
            if (n < 0) {
                resp.status = n;
                return write_exact(client_fd, &resp, sizeof(resp));
            }
            resp.status = 0;
            resp.payload_bytes = (uint32_t)((size_t)n * sizeof(struct dijun_ir_freq_range));
            int wrc = write_exact(client_fd, &resp, sizeof(resp));
            if (wrc != 0 || resp.payload_bytes == 0U) {
                return wrc;
            }
            return write_exact(client_fd, ranges, resp.payload_bytes);
        }

        case DIJUN_IR_OP_TRANSMIT: {
            if (req.pattern_count == 0U || req.pattern_count > DIJUN_IR_MAX_PATTERN_LEN) {
                resp.status = -EINVAL;
                return write_exact(client_fd, &resp, sizeof(resp));
            }
            size_t pbytes = (size_t)req.pattern_count * sizeof(int32_t);
            int32_t *pat = (int32_t *)malloc(pbytes);
            if (pat == NULL) {
                resp.status = -ENOMEM;
                return write_exact(client_fd, &resp, sizeof(resp));
            }
            int prc = read_exact(client_fd, pat, pbytes);
            if (prc != 0) {
                free(pat);
                return prc;
            }
            enum dijun_ir_channel chan = (req.channel <= (uint32_t)DIJUN_IR_CHAN_CLI)
                                             ? (enum dijun_ir_channel)req.channel
                                             : DIJUN_IR_CHAN_ANCO_CONT;
            struct dijun_ir_encode_meta meta;
            memset(&meta, 0, sizeof(meta));
            int trc = dijun_ir_transmit_serialized((int)req.carrier_hz, pat,
                                                   (int)req.pattern_count, chan, &meta);
            free(pat);
            resp.status = trc;
            resp.spi_bytes = (trc == 0) ? meta.byte_len : 0U;
            return write_exact(client_fd, &resp, sizeof(resp));
        }

        case DIJUN_IR_OP_GET_STATS: {
            struct dijun_ir_stats st;
            dijun_ir_get_stats(&st);
            resp.status = 0;
            resp.payload_bytes = (uint32_t)sizeof(st);
            int wrc = write_exact(client_fd, &resp, sizeof(resp));
            if (wrc != 0) {
                return wrc;
            }
            return write_exact(client_fd, &st, sizeof(st));
        }

        case DIJUN_IR_OP_GET_CAPABILITIES: {
            struct dijun_ir_capabilities caps;
            int crc = dijun_ir_get_capabilities(&caps);
            resp.status = crc;
            if (crc != 0) {
                return write_exact(client_fd, &resp, sizeof(resp));
            }
            resp.payload_bytes = (uint32_t)sizeof(caps);
            int wrc = write_exact(client_fd, &resp, sizeof(resp));
            if (wrc != 0) {
                return wrc;
            }
            return write_exact(client_fd, &caps, sizeof(caps));
        }

        case DIJUN_IR_OP_TRANSMIT_EX: {
            if (req.pattern_count == 0U || req.pattern_count > DIJUN_IR_MAX_PATTERN_LEN) {
                resp.status = -EINVAL;
                return write_exact(client_fd, &resp, sizeof(resp));
            }
            struct dijun_ir_v1_tx_ext ext;
            memset(&ext, 0, sizeof(ext));
            int erc = read_exact(client_fd, &ext, sizeof(ext));
            if (erc != 0) {
                return erc;
            }
            size_t pbytes = (size_t)req.pattern_count * sizeof(int32_t);
            int32_t *pat = (int32_t *)malloc(pbytes);
            if (pat == NULL) {
                resp.status = -ENOMEM;
                return write_exact(client_fd, &resp, sizeof(resp));
            }
            int prc = read_exact(client_fd, pat, pbytes);
            if (prc != 0) {
                free(pat);
                return prc;
            }
            if (ext.emitter_id >= (uint16_t)DIJUN_IR_EMITTER_MAX ||
                ext.timeout_ms > DIJUN_IR_MAX_TIMEOUT_MS) {
                free(pat);
                resp.status = -EINVAL;
                return write_exact(client_fd, &resp, sizeof(resp));
            }
            {
                uint32_t eff_ms = (ext.timeout_ms > 0U) ? ext.timeout_ms : DIJUN_IR_DEFAULT_TIMEOUT_MS;
                set_sock_timeouts(client_fd, (int)(eff_ms + 1000U));
            }
            enum dijun_ir_channel chan = (req.channel <= (uint32_t)DIJUN_IR_CHAN_CLI)
                                             ? (enum dijun_ir_channel)req.channel
                                             : DIJUN_IR_CHAN_ANCO_CONT;
            struct dijun_ir_tx_params params;
            params.emitter = (enum dijun_ir_emitter_id)ext.emitter_id;
            params.duty_pct = (uint32_t)ext.duty_pct;
            params.timeout_ms = ext.timeout_ms;
            struct dijun_ir_encode_meta meta;
            memset(&meta, 0, sizeof(meta));
            int trc = dijun_ir_transmit_ex((int)req.carrier_hz, pat,
                                           (int)req.pattern_count, chan, &params, &meta);
            free(pat);
            resp.status = trc;
            resp.spi_bytes = (trc == 0) ? meta.byte_len : 0U;
            return write_exact(client_fd, &resp, sizeof(resp));
        }

        default: {
            resp.status = -ENOSYS;
            return write_exact(client_fd, &resp, sizeof(resp));
        }
    }
}

int dijun_ir_v1_serve_loop(int listen_fd, volatile int *stop_flag)
{
    if (listen_fd < 0) {
        return -EBADF;
    }
    for (;;) {
        if (stop_flag != NULL && __atomic_load_n(stop_flag, __ATOMIC_ACQUIRE) != 0) {
            break;
        }
        struct pollfd pfd;
        pfd.fd = listen_fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        /* BH13 zero-idle power invariant: pure blocking poll(-1).
         * Shutdown on listen_fd or signal delivery wakes poll(-1) immediately. */
        int prc = poll(&pfd, 1, -1);
        if (stop_flag != NULL && __atomic_load_n(stop_flag, __ATOMIC_ACQUIRE) != 0) {
            break;
        }
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        if (prc == 0) {
            continue;
        }
        if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
            if (stop_flag != NULL && __atomic_load_n(stop_flag, __ATOMIC_ACQUIRE) != 0) {
                break;
            }
            return -EIO;
        }
        if (pfd.revents & POLLIN) {
            int cfd = accept4(listen_fd, NULL, NULL, SOCK_CLOEXEC);
            if (cfd < 0) {
                if (stop_flag != NULL && __atomic_load_n(stop_flag, __ATOMIC_ACQUIRE) != 0) {
                    break;
                }
                if (errno == EINTR || errno == EAGAIN) {
                    continue;
                }
                return -errno;
            }
            (void)dijun_ir_v1_handle_client_fd(cfd);
            close(cfd);
        }
    }
    return 0;
}

static int connect_v1_socket_timeout(const char *sock_path, int timeout_ms)
{
    const char *candidates[3];
    size_t ncand = 0U;
    if (sock_path != NULL && sock_path[0] != '\0') {
        candidates[ncand++] = sock_path;
    } else {
        const char *env = getenv("DIJUN_IR_V1_SOCK");
        if (env != NULL && env[0] != '\0') {
            candidates[ncand++] = env;
        }
        candidates[ncand++] = DIJUN_IR_V1_SOCK_DEFAULT;
        candidates[ncand++] = DIJUN_IR_V1_SOCK_CONT;
    }

    int eff_ms = (timeout_ms > 0) ? timeout_ms : DIJUN_IR_V1_TIMEOUT_MS;
    if (eff_ms > (int)(DIJUN_IR_MAX_TIMEOUT_MS + 2000U)) {
        eff_ms = (int)(DIJUN_IR_MAX_TIMEOUT_MS + 2000U);
    }

    int last_err = -ENOENT;
    for (size_t i = 0U; i < ncand; ++i) {
        struct sockaddr_un addr;
        memset(&addr, 0, sizeof(addr));
        if (strlen(candidates[i]) >= sizeof(addr.sun_path)) {
            last_err = -ENAMETOOLONG;
            continue;
        }
        int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) {
            return -errno;
        }
        set_sock_timeouts(fd, eff_ms);
        addr.sun_family = AF_UNIX;
        snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", candidates[i]);
        if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
            return fd;
        }
        last_err = -errno;
        close(fd);
    }
    return last_err;
}

static int connect_v1_socket(const char *sock_path)
{
    return connect_v1_socket_timeout(sock_path, DIJUN_IR_V1_TIMEOUT_MS);
}

static uint32_t next_seq_id(void)
{
    static uint32_t s_seq = 0U;
    return __atomic_add_fetch(&s_seq, 1U, __ATOMIC_RELAXED);
}

int dijun_ir_v1_client_ping(const char *sock_path)
{
    int fd = connect_v1_socket(sock_path);
    if (fd < 0) {
        return fd;
    }
    struct dijun_ir_v1_req_hdr req;
    memset(&req, 0, sizeof(req));
    req.magic = DIJUN_IR_V1_MAGIC;
    req.version = DIJUN_IR_V1_VERSION;
    req.opcode = DIJUN_IR_OP_PING;
    req.seq_id = next_seq_id();

    int rc = write_exact(fd, &req, sizeof(req));
    struct dijun_ir_v1_resp_hdr resp;
    memset(&resp, 0, sizeof(resp));
    if (rc == 0) {
        rc = read_exact(fd, &resp, sizeof(resp));
    }
    close(fd);
    if (rc != 0) {
        return rc;
    }
    if (resp.magic != DIJUN_IR_V1_MAGIC || resp.seq_id != req.seq_id) {
        return -EPROTO;
    }
    return resp.status;
}

int dijun_ir_v1_client_get_freqs(const char *sock_path,
                                 struct dijun_ir_freq_range *out_ranges,
                                 size_t max_ranges, size_t *out_count)
{
    if (out_ranges == NULL || out_count == NULL || max_ranges == 0U) {
        return -EINVAL;
    }
    *out_count = 0U;

    int fd = connect_v1_socket(sock_path);
    if (fd < 0) {
        return fd;
    }
    struct dijun_ir_v1_req_hdr req;
    memset(&req, 0, sizeof(req));
    req.magic = DIJUN_IR_V1_MAGIC;
    req.version = DIJUN_IR_V1_VERSION;
    req.opcode = DIJUN_IR_OP_GET_CARRIER_FREQ;
    req.seq_id = next_seq_id();

    int rc = write_exact(fd, &req, sizeof(req));
    struct dijun_ir_v1_resp_hdr resp;
    memset(&resp, 0, sizeof(resp));
    if (rc == 0) {
        rc = read_exact(fd, &resp, sizeof(resp));
    }
    if (rc != 0) {
        close(fd);
        return rc;
    }
    if (resp.magic != DIJUN_IR_V1_MAGIC || resp.seq_id != req.seq_id) {
        close(fd);
        return -EPROTO;
    }
    if (resp.status != 0) {
        close(fd);
        return resp.status;
    }
    if ((resp.payload_bytes % sizeof(struct dijun_ir_freq_range)) != 0U) {
        close(fd);
        return -EPROTO;
    }
    size_t cnt = resp.payload_bytes / sizeof(struct dijun_ir_freq_range);
    if (cnt > DIJUN_IR_V1_MAX_FREQS) {
        close(fd);
        return -EPROTO;
    }
    struct dijun_ir_freq_range tmp[DIJUN_IR_V1_MAX_FREQS];
    if (resp.payload_bytes > 0U) {
        rc = read_exact(fd, tmp, resp.payload_bytes);
        if (rc != 0) {
            close(fd);
            return rc;
        }
    }
    close(fd);

    size_t copy_n = (cnt < max_ranges) ? cnt : max_ranges;
    if (copy_n > 0U) {
        memcpy(out_ranges, tmp, copy_n * sizeof(struct dijun_ir_freq_range));
    }
    *out_count = copy_n;
    return 0;
}

int dijun_ir_v1_client_transmit_chan(const char *sock_path, int carrier_hz,
                                      const int32_t *pattern, int pattern_len,
                                      enum dijun_ir_channel chan,
                                      uint32_t *out_spi_bytes)
{
    /* Fail-fast local boundary check before opening any socket */
    int vrc = dijun_ir_validate_request(carrier_hz, pattern, pattern_len);
    if (vrc != 0) {
        return vrc;
    }

    int fd = connect_v1_socket(sock_path);
    if (fd < 0) {
        return fd;
    }
    struct dijun_ir_v1_req_hdr req;
    memset(&req, 0, sizeof(req));
    req.magic = DIJUN_IR_V1_MAGIC;
    req.version = DIJUN_IR_V1_VERSION;
    req.opcode = DIJUN_IR_OP_TRANSMIT;
    req.seq_id = next_seq_id();
    req.carrier_hz = (uint32_t)carrier_hz;
    req.pattern_count = (uint32_t)pattern_len;
    req.channel = (uint32_t)chan;

    int rc = write_exact(fd, &req, sizeof(req));
    if (rc == 0) {
        rc = write_exact(fd, pattern, (size_t)pattern_len * sizeof(int32_t));
    }
    struct dijun_ir_v1_resp_hdr resp;
    memset(&resp, 0, sizeof(resp));
    if (rc == 0) {
        rc = read_exact(fd, &resp, sizeof(resp));
    }
    close(fd);
    if (rc != 0) {
        return rc;
    }
    if (resp.magic != DIJUN_IR_V1_MAGIC || resp.seq_id != req.seq_id) {
        return -EPROTO;
    }
    if (resp.status == 0 && out_spi_bytes != NULL) {
        *out_spi_bytes = resp.spi_bytes;
    }
    return resp.status;
}

int dijun_ir_v1_client_transmit(const char *sock_path, int carrier_hz,
                                const int32_t *pattern, int pattern_len,
                                uint32_t *out_spi_bytes)
{
    return dijun_ir_v1_client_transmit_chan(sock_path, carrier_hz, pattern, pattern_len,
                                            DIJUN_IR_CHAN_ANCO_CONT, out_spi_bytes);
}

int dijun_ir_v1_client_get_stats(const char *sock_path, struct dijun_ir_stats *out_stats)
{
    if (out_stats == NULL) {
        return -EINVAL;
    }
    int fd = connect_v1_socket(sock_path);
    if (fd < 0) {
        return fd;
    }
    struct dijun_ir_v1_req_hdr req;
    memset(&req, 0, sizeof(req));
    req.magic = DIJUN_IR_V1_MAGIC;
    req.version = DIJUN_IR_V1_VERSION;
    req.opcode = DIJUN_IR_OP_GET_STATS;
    req.seq_id = next_seq_id();

    int rc = write_exact(fd, &req, sizeof(req));
    struct dijun_ir_v1_resp_hdr resp;
    memset(&resp, 0, sizeof(resp));
    if (rc == 0) {
        rc = read_exact(fd, &resp, sizeof(resp));
    }
    if (rc != 0) {
        close(fd);
        return rc;
    }
    if (resp.magic != DIJUN_IR_V1_MAGIC || resp.seq_id != req.seq_id ||
        resp.status != 0 || resp.payload_bytes != sizeof(*out_stats)) {
        close(fd);
        return (resp.status != 0) ? resp.status : -EPROTO;
    }
    rc = read_exact(fd, out_stats, sizeof(*out_stats));
    close(fd);
    return rc;
}

int dijun_ir_v1_client_get_capabilities(const char *sock_path,
                                        struct dijun_ir_capabilities *out_caps)
{
    if (out_caps == NULL) {
        return -EINVAL;
    }
    int fd = connect_v1_socket(sock_path);
    if (fd < 0) {
        return fd;
    }
    struct dijun_ir_v1_req_hdr req;
    memset(&req, 0, sizeof(req));
    req.magic = DIJUN_IR_V1_MAGIC;
    req.version = DIJUN_IR_V1_VERSION;
    req.opcode = DIJUN_IR_OP_GET_CAPABILITIES;
    req.seq_id = next_seq_id();

    int rc = write_exact(fd, &req, sizeof(req));
    struct dijun_ir_v1_resp_hdr resp;
    memset(&resp, 0, sizeof(resp));
    if (rc == 0) {
        rc = read_exact(fd, &resp, sizeof(resp));
    }
    if (rc != 0) {
        close(fd);
        return rc;
    }
    if (resp.magic != DIJUN_IR_V1_MAGIC || resp.seq_id != req.seq_id ||
        resp.status != 0 || resp.payload_bytes != sizeof(*out_caps)) {
        close(fd);
        return (resp.status != 0) ? resp.status : -EPROTO;
    }
    rc = read_exact(fd, out_caps, sizeof(*out_caps));
    close(fd);
    return rc;
}

int dijun_ir_v1_client_transmit_ex(const char *sock_path, int carrier_hz,
                                   const int32_t *pattern, int pattern_len,
                                   enum dijun_ir_channel chan,
                                   const struct dijun_ir_tx_params *params,
                                   uint32_t *out_spi_bytes)
{
    uint32_t duty_pct = (params != NULL) ? params->duty_pct : 0U;
    uint32_t timeout_ms = (params != NULL) ? params->timeout_ms : 0U;
    enum dijun_ir_emitter_id emitter = (params != NULL) ? params->emitter : DIJUN_IR_EMITTER_AUTO;
    if (emitter >= DIJUN_IR_EMITTER_MAX || timeout_ms > DIJUN_IR_MAX_TIMEOUT_MS) {
        return -EINVAL;
    }
    if (dijun_ir_validate_duty_pct(duty_pct) != 0) {
        return -EINVAL;
    }
    int vrc = dijun_ir_validate_request(carrier_hz, pattern, pattern_len);
    if (vrc != 0) {
        return vrc;
    }

    int sock_timeout_ms = (int)((timeout_ms > 0U ? timeout_ms : DIJUN_IR_DEFAULT_TIMEOUT_MS) + 1000U);
    int fd = connect_v1_socket_timeout(sock_path, sock_timeout_ms);
    if (fd < 0) {
        return fd;
    }
    struct dijun_ir_v1_req_hdr req;
    memset(&req, 0, sizeof(req));
    req.magic = DIJUN_IR_V1_MAGIC;
    req.version = DIJUN_IR_V1_VERSION;
    req.opcode = DIJUN_IR_OP_TRANSMIT_EX;
    req.seq_id = next_seq_id();
    req.carrier_hz = (uint32_t)carrier_hz;
    req.pattern_count = (uint32_t)pattern_len;
    req.channel = (uint32_t)chan;

    struct dijun_ir_v1_tx_ext ext;
    ext.emitter_id = (uint16_t)emitter;
    ext.duty_pct = (uint16_t)duty_pct;
    ext.timeout_ms = timeout_ms;

    int rc = write_exact(fd, &req, sizeof(req));
    if (rc == 0) {
        rc = write_exact(fd, &ext, sizeof(ext));
    }
    if (rc == 0) {
        rc = write_exact(fd, pattern, (size_t)pattern_len * sizeof(int32_t));
    }
    struct dijun_ir_v1_resp_hdr resp;
    memset(&resp, 0, sizeof(resp));
    if (rc == 0) {
        rc = read_exact(fd, &resp, sizeof(resp));
    }
    close(fd);
    if (rc != 0) {
        return rc;
    }
    if (resp.magic != DIJUN_IR_V1_MAGIC || resp.seq_id != req.seq_id) {
        return -EPROTO;
    }
    if (resp.status == 0 && out_spi_bytes != NULL) {
        *out_spi_bytes = resp.spi_bytes;
    }
    return resp.status;
}
