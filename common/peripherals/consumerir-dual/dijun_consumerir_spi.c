/* SPDX-License-Identifier: Apache-2.0
 * dijun_consumerir_spi.c - Upgraded pure OHOS musl libconsumerir.so loaded by
 * stock .115 libconsumer_ir_service_1.0.z.so (consumerir_open + __cfi_check).
 *
 * BUG-IR-3G/3H single-owner hardware contract:
 *   1. Routes transmit requests first over /dev/unix/socket/dijun/ir.v1 to the
 *      resident consumerir_host owner so /dev/ir_spi idata->nusers stays == 1;
 *   2. Falls back to dijun_ir_transmit_serialized ONLY when ir.v1 is absent in
 *      standalone offline tests, which itself enforces mandatory flock Fail-Closed.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "dijun_ir_core.h"
#include "dijun_ir_v1_proto.h"

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

_Static_assert(sizeof(int) == sizeof(int32_t), "int must match int32_t for IR pattern ABI");

#define DIJUN_IR_NUSERS_MAX_RETRIES 2

struct dijun_consumerir_dev {
    int (*transmit)(void *dev, int carrier_freq, const int *pattern, int pattern_len);
    int (*get_num_carrier_freqs)(void *dev);
    int (*get_carrier_freqs)(void *dev, size_t count, struct dijun_ir_freq_range *list);
    int (*close_dev)(void *dev);
};

/* Reject relative paths, empty paths, double slashes, /./ segments, and .. traversal. */
static bool ir_path_is_canonical_safe(const char *path)
{
    if (path == NULL || path[0] != '/') {
        return false;
    }
    const char *p = path;
    while (*p != '\0') {
        if (p[0] == '/' && p[1] == '/') {
            return false;
        }
        if (p[0] == '/') {
            const char *seg = p + 1;
            if (seg[0] == '\0') {
                return false;
            }
            if (seg[0] == '.' && (seg[1] == '\0' || seg[1] == '/')) {
                return false;
            }
            if (seg[0] == '.' && seg[1] == '.' && (seg[2] == '\0' || seg[2] == '/')) {
                return false;
            }
        }
        ++p;
    }
    return true;
}

/* Pre-validate fallback nodes with lstat() ONLY (never open /dev/ir_spi outside flock
 * to preserve kernel ir-spi.c:181 idata->nusers <= 1 single-owner invariant). */
static int ir_validate_fallback_nodes(const char *dev_path, const char *lock_path)
{
    if (!ir_path_is_canonical_safe(dev_path) || !ir_path_is_canonical_safe(lock_path)) {
        return -EINVAL;
    }

    struct stat dst;
    memset(&dst, 0, sizeof(dst));
    if (lstat(dev_path, &dst) == 0) {
        if (S_ISLNK(dst.st_mode)) {
            return -ELOOP;
        }
        if (S_ISFIFO(dst.st_mode) || S_ISDIR(dst.st_mode) || S_ISSOCK(dst.st_mode) ||
            S_ISBLK(dst.st_mode)) {
            return -ENOTTY;
        }
#ifndef DIJUN_HOST_TEST
        if (!S_ISCHR(dst.st_mode)) {
            return -ENOTTY;
        }
#endif
    } else if (errno != ENOENT) {
        return -errno;
    }

    struct stat lst;
    memset(&lst, 0, sizeof(lst));
    if (lstat(lock_path, &lst) == 0) {
        if (S_ISLNK(lst.st_mode)) {
            return -ELOOP;
        }
        if (!S_ISREG(lst.st_mode)) {
            return -EINVAL;
        }
    } else if (errno != ENOENT) {
        return -errno;
    }

    /* dijun_ir_core.c falls back to DIJUN_IR_LOCK_FALLBACK when default lock fails to open. */
    if (strcmp(lock_path, DIJUN_IR_LOCK_DEFAULT) == 0) {
        struct stat fbst;
        memset(&fbst, 0, sizeof(fbst));
        if (lstat(DIJUN_IR_LOCK_FALLBACK, &fbst) == 0) {
            if (S_ISLNK(fbst.st_mode)) {
                return -ELOOP;
            }
            if (!S_ISREG(fbst.st_mode)) {
                return -EINVAL;
            }
        } else if (errno != ENOENT && errno != EACCES && errno != ENOTDIR) {
            return -errno;
        }
    }
    return 0;
}

static int ir_validate_v1_sock_node(const char *path)
{
    if (path == NULL || path[0] == '\0') {
        return 0;
    }
    if (!ir_path_is_canonical_safe(path)) {
        return -EINVAL;
    }
    struct stat sst;
    memset(&sst, 0, sizeof(sst));
    if (lstat(path, &sst) == 0) {
        if (S_ISLNK(sst.st_mode)) {
            return -ELOOP;
        }
        if (!S_ISSOCK(sst.st_mode)) {
            return -ENOTSOCK;
        }
    } else if (errno != ENOENT && errno != EACCES && errno != ENOTDIR) {
        return -errno;
    }
    return 0;
}

static void ir_sleep_ms(unsigned int ms)
{
    struct timespec req;
    req.tv_sec = (time_t)(ms / 1000U);
    req.tv_nsec = (long)((ms % 1000U) * 1000000U);
    while (nanosleep(&req, &req) != 0 && errno == EINTR) {
    }
}

static int ir_spi_transmit(void *dev, int carrier_freq, const int *pattern, int pattern_len)
{
    if (dev == NULL || pattern == NULL || pattern_len <= 0 ||
        pattern_len > DIJUN_IR_MAX_PATTERN_LEN) {
        return -EINVAL;
    }
    int vrc = dijun_ir_validate_request(carrier_freq, (const int32_t *)pattern, pattern_len);
    if (vrc != 0) {
        return vrc;
    }

    const char *v1_env = getenv("DIJUN_IR_V1_SOCK");
    if (v1_env != NULL && v1_env[0] != '\0') {
        int src = ir_validate_v1_sock_node(v1_env);
        if (src != 0) {
            return src;
        }
    }
    {
        int drc1 = ir_validate_v1_sock_node(DIJUN_IR_V1_SOCK_DEFAULT);
        if (drc1 != 0) {
            return drc1;
        }
        int drc2 = ir_validate_v1_sock_node(DIJUN_IR_V1_SOCK_CONT);
        if (drc2 != 0) {
            return drc2;
        }
    }

    int urc = dijun_ir_v1_client_transmit_chan(NULL, carrier_freq,
                                               (const int32_t *)pattern, pattern_len,
                                               DIJUN_IR_CHAN_NATIVE_HMOS, NULL);
    /* Only fall back when ir.v1 daemon socket is absent/not listening; never bypass
     * a live arbiter on -EPERM/-EBUSY/-EACCES/-ETIMEDOUT (protects nusers == 1). */
    if (urc != -ENOENT && urc != -ECONNREFUSED) {
        return urc;
    }

    int nrc = ir_validate_fallback_nodes(dijun_ir_resolve_dev_path(),
                                         dijun_ir_resolve_lock_path());
    if (nrc != 0) {
        return nrc;
    }

    static const unsigned int kRetryDelayMs[DIJUN_IR_NUSERS_MAX_RETRIES] = { 15U, 30U };
    int rc = -EIO;
    for (int attempt = 0; attempt <= DIJUN_IR_NUSERS_MAX_RETRIES; ++attempt) {
        rc = dijun_ir_transmit_serialized(carrier_freq, (const int32_t *)pattern, pattern_len,
                                          DIJUN_IR_CHAN_NATIVE_HMOS, NULL);
        if ((rc != -EPERM && rc != -EBUSY) || attempt == DIJUN_IR_NUSERS_MAX_RETRIES) {
            break;
        }
        ir_sleep_ms(kRetryDelayMs[attempt]);
    }
    return rc;
}

static int ir_spi_get_num_freqs(void *dev)
{
    if (dev == NULL) {
        return -EINVAL;
    }
    return dijun_ir_get_num_carrier_freqs();
}

static int ir_spi_get_freqs(void *dev, size_t count, struct dijun_ir_freq_range *list)
{
    if (dev == NULL) {
        return -EINVAL;
    }
    if (count == 0U) {
        return 0;
    }
    return dijun_ir_get_carrier_freqs(count, list);
}

static int ir_spi_close(void *dev)
{
    free(dev);
    return 0;
}

__attribute__((visibility("default"), aligned(4096)))
void __cfi_check(uint64_t call_site_type_id, void *target_addr, void *diag_data)
{
    (void)call_site_type_id;
    (void)target_addr;
    (void)diag_data;
}

__attribute__((visibility("default")))
int consumerir_open(struct dijun_consumerir_dev **out_dev)
{
    if (out_dev == NULL) {
        return -EINVAL;
    }
    struct dijun_consumerir_dev *d =
        (struct dijun_consumerir_dev *)calloc(1U, sizeof(*d));
    if (d == NULL) {
        return -ENOMEM;
    }
    d->transmit = ir_spi_transmit;
    d->get_num_carrier_freqs = ir_spi_get_num_freqs;
    d->get_carrier_freqs = ir_spi_get_freqs;
    d->close_dev = ir_spi_close;
    *out_dev = d;
    return 0;
}
