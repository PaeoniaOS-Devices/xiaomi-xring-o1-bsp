/* SPDX-License-Identifier: Apache-2.0
 * dijun_consumerir_driver.c - Pure OHOS musl libconsumerir_driver.z.so for
 * consumerir_host (HDF DevHost) + /dev/unix/socket/dijun/ir.v1 arbitration.
 *
 * Verified against donor .115 libconsumerir_driver.z.so & libconsumerir_stub_1.0.z.so:
 *   - Exported symbol `driverDesc` -> struct HdfDriverEntry {
 *       moduleVersion = 1,
 *       moduleName    = "consumerir_interface_service",
 *       Bind, Init, Release
 *     }
 *   - Interface descriptor: "ohos.hdi.consumerir.v1_0.ConsumerIr"
 *   - HDI IPC commands:
 *       0 = CMD_CONSUMER_IR_GET_VERSION     (reply: uint32 major=1, uint32 minor=0)
 *       1 = CMD_CONSUMER_IR_TRANSMIT        (in: int32 freq, uint32 cnt, int32[cnt]; reply: bool ret)
 *       2 = CMD_CONSUMER_IR_GET_CARRIER_FREQS (in: bool memSet [, uint32 cap];
 *                                              reply: bool ret, uint32 cnt, ConsumerIrFreqRange[cnt])
 *   - Also exports `consumerir_open` and `__cfi_check` for seamless compatibility
 *     with stock libconsumer_ir_service_1.0.z.so & probe harnesses.
 *   - Zero abort/assert/fchmod/chmod/emutls, DT_NEEDED=[libc.so] only (HDF SBuf
 *     helpers dynamically resolved via dlsym(RTLD_DEFAULT) inside hdf_devhost).
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "dijun_ir_core.h"
#include "dijun_ir_v1_proto.h"

#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define HDF_SUCCESS             0
#define HDF_FAILURE             (-1)
#define HDF_ERR_INVALID_PARAM   (-3)
#define HDF_ERR_INVALID_OBJECT  (-4)
#define HDF_ERR_NOT_SUPPORT     (-10)

#define CMD_CONSUMER_IR_GET_VERSION        0
#define CMD_CONSUMER_IR_TRANSMIT           1
#define CMD_CONSUMER_IR_GET_CARRIER_FREQS  2

#define CONSUMERIR_IFACE_DESC   "ohos.hdi.consumerir.v1_0.ConsumerIr"

/* Exact OpenHarmony HDF C ABI structures (verified against donor .115 .data/.text) */
struct HdfObject {
    int32_t objectId;
};

struct HdfSBuf;
struct HdfDeviceIoClient;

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
    uint32_t deviceClass;
    void *priv;
};

struct HdfDriverEntry {
    int32_t moduleVersion;
    const char *moduleName;
    int32_t (*Bind)(struct HdfDeviceObject *deviceObject);
    int32_t (*Init)(struct HdfDeviceObject *deviceObject);
    void (*Release)(struct HdfDeviceObject *deviceObject);
};

/* C-ABI consumerir HAL struct expected by consumerir_open() */
struct dijun_consumerir_dev {
    int (*transmit)(void *dev, int carrier_freq, const int *pattern, int pattern_len);
    int (*get_num_carrier_freqs)(void *dev);
    int (*get_carrier_freqs)(void *dev, size_t count, struct dijun_ir_freq_range *list);
    int (*close_dev)(void *dev);
};

/* Dynamically resolved OpenHarmony HDF SBuf/DeviceObject C symbols */
struct dijun_hdf_sbuf_ops {
    bool (*set_iface_desc)(struct HdfDeviceObject *dev, const char *desc);
    bool (*check_iface_desc)(struct HdfDeviceObject *dev, struct HdfSBuf *data);
    bool (*read_int32)(struct HdfSBuf *sbuf, int32_t *val);
    bool (*read_uint32)(struct HdfSBuf *sbuf, uint32_t *val);
    bool (*read_uint8)(struct HdfSBuf *sbuf, uint8_t *val);
    const uint8_t *(*read_unpad_buf)(struct HdfSBuf *sbuf, size_t len);
    bool (*write_uint32)(struct HdfSBuf *sbuf, uint32_t val);
    bool (*write_uint8)(struct HdfSBuf *sbuf, uint8_t val);
    bool (*write_unpad_buf)(struct HdfSBuf *sbuf, const uint8_t *data, uint32_t len);
};

struct dijun_consumerir_host_ctx {
    struct IDeviceIoService io_service;
    struct HdfDeviceObject *device_obj;
    struct dijun_hdf_sbuf_ops sbuf;
    int v1_listen_fd;
    pthread_t v1_thread;
    int v1_thread_started;
    volatile int v1_stop_flag;
};

static struct dijun_consumerir_host_ctx *g_host_ctx = NULL;
static pthread_mutex_t g_host_ctx_mu = PTHREAD_MUTEX_INITIALIZER;

#ifdef DIJUN_HOST_TEST
static struct dijun_hdf_sbuf_ops g_test_sbuf_ops = {0};
static int g_use_test_sbuf_ops = 0;

void dijun_consumerir_set_sbuf_ops_for_test(const struct dijun_hdf_sbuf_ops *ops)
{
    pthread_mutex_lock(&g_host_ctx_mu);
    if (ops != NULL) {
        g_test_sbuf_ops = *ops;
        g_use_test_sbuf_ops = 1;
    } else {
        memset(&g_test_sbuf_ops, 0, sizeof(g_test_sbuf_ops));
        g_use_test_sbuf_ops = 0;
    }
    pthread_mutex_unlock(&g_host_ctx_mu);
}
#endif

static void resolve_hdf_sbuf_ops(struct dijun_hdf_sbuf_ops *out)
{
    memset(out, 0, sizeof(*out));
#ifdef DIJUN_HOST_TEST
    if (g_use_test_sbuf_ops) {
        *out = g_test_sbuf_ops;
        return;
    }
#endif
    void *sym = NULL;
#define RESOLVE_SYM(field, name)                              \
    do {                                                      \
        sym = dlsym(RTLD_DEFAULT, (name));                    \
        if (sym != NULL) {                                    \
            memcpy(&(out->field), &sym, sizeof(sym));         \
        }                                                     \
    } while (0)

    RESOLVE_SYM(set_iface_desc,   "HdfDeviceObjectSetInterfaceDesc");
    RESOLVE_SYM(check_iface_desc, "HdfDeviceObjectCheckInterfaceDesc");
    RESOLVE_SYM(read_int32,       "HdfSbufReadInt32");
    RESOLVE_SYM(read_uint32,      "HdfSbufReadUint32");
    RESOLVE_SYM(read_uint8,       "HdfSbufReadUint8");
    RESOLVE_SYM(read_unpad_buf,   "HdfSbufReadUnpadBuffer");
    RESOLVE_SYM(write_uint32,     "HdfSbufWriteUint32");
    RESOLVE_SYM(write_uint8,      "HdfSbufWriteUint8");
    RESOLVE_SYM(write_unpad_buf,  "HdfSbufWriteUnpadBuffer");
#undef RESOLVE_SYM
}

static void *v1_server_thread_main(void *arg)
{
    struct dijun_consumerir_host_ctx *ctx = (struct dijun_consumerir_host_ctx *)arg;
    if (ctx != NULL && ctx->v1_listen_fd >= 0) {
        (void)dijun_ir_v1_serve_loop(ctx->v1_listen_fd, &ctx->v1_stop_flag);
    }
    return NULL;
}

static void try_start_v1_arbiter_locked(struct dijun_consumerir_host_ctx *ctx)
{
    if (ctx == NULL || ctx->v1_thread_started) {
        return;
    }
    const char *embed = getenv("DIJUN_IR_V1_EMBED");
    if (embed != NULL && embed[0] == '0') {
        return;
    }
    const char *sp = getenv("DIJUN_IR_V1_SOCK");
    int lfd = dijun_ir_v1_listen_open(sp);
    if (lfd >= 0) {
        ctx->v1_listen_fd = lfd;
        ctx->v1_stop_flag = 0;
        if (pthread_create(&ctx->v1_thread, NULL, v1_server_thread_main, ctx) == 0) {
            ctx->v1_thread_started = 1;
        } else {
            close(lfd);
            ctx->v1_listen_fd = -1;
        }
    }
}

static int32_t ConsumerIrDriverDispatch(struct HdfDeviceIoClient *client, int cmdId,
                                        struct HdfSBuf *data, struct HdfSBuf *reply)
{
    (void)client;
    pthread_mutex_lock(&g_host_ctx_mu);
    struct dijun_consumerir_host_ctx *ctx = g_host_ctx;
    if (ctx != NULL && !ctx->v1_thread_started) {
        try_start_v1_arbiter_locked(ctx);
    }
    pthread_mutex_unlock(&g_host_ctx_mu);

    if (ctx == NULL || data == NULL || reply == NULL) {
        return HDF_ERR_INVALID_PARAM;
    }

    const struct dijun_hdf_sbuf_ops *sb = &ctx->sbuf;
    if (sb->check_iface_desc != NULL && ctx->device_obj != NULL) {
        if (!sb->check_iface_desc(ctx->device_obj, data)) {
            return HDF_ERR_INVALID_PARAM;
        }
    }

    if (cmdId == CMD_CONSUMER_IR_GET_VERSION) {
        if (sb->write_uint32 == NULL) {
            return HDF_FAILURE;
        }
        if (!sb->write_uint32(reply, 1U) || !sb->write_uint32(reply, 0U)) {
            return HDF_FAILURE;
        }
        return HDF_SUCCESS;
    }

    if (cmdId == CMD_CONSUMER_IR_TRANSMIT) {
        if (sb->read_int32 == NULL || sb->read_uint32 == NULL ||
            sb->read_unpad_buf == NULL || sb->write_uint8 == NULL) {
            return HDF_FAILURE;
        }
        int32_t carrier_hz = 0;
        uint32_t pattern_cnt = 0U;
        if (!sb->read_int32(data, &carrier_hz) || !sb->read_uint32(data, &pattern_cnt)) {
            return HDF_ERR_INVALID_PARAM;
        }
        if (pattern_cnt == 0U || pattern_cnt > DIJUN_IR_MAX_PATTERN_LEN) {
            (void)sb->write_uint8(reply, 0U);
            return HDF_SUCCESS;
        }
        size_t bytes = (size_t)pattern_cnt * sizeof(int32_t);
        const uint8_t *raw = sb->read_unpad_buf(data, bytes);
        if (raw == NULL) {
            return HDF_ERR_INVALID_PARAM;
        }
        int32_t *aligned_pat = (int32_t *)malloc(bytes);
        if (aligned_pat == NULL) {
            (void)sb->write_uint8(reply, 0U);
            return HDF_FAILURE;
        }
        memcpy(aligned_pat, raw, bytes);
        int trc = dijun_ir_transmit_serialized(carrier_hz, aligned_pat, (int)pattern_cnt,
                                               DIJUN_IR_CHAN_NATIVE_HMOS, NULL);
        free(aligned_pat);
        if (!sb->write_uint8(reply, (trc == 0) ? 1U : 0U)) {
            return HDF_FAILURE;
        }
        return HDF_SUCCESS;
    }

    if (cmdId == CMD_CONSUMER_IR_GET_CARRIER_FREQS) {
        if (sb->read_uint8 == NULL || sb->write_uint8 == NULL ||
            sb->write_uint32 == NULL || sb->write_unpad_buf == NULL) {
            return HDF_FAILURE;
        }
        uint8_t mem_set = 0U;
        if (!sb->read_uint8(data, &mem_set)) {
            return HDF_ERR_INVALID_PARAM;
        }
        if (mem_set != 0U && sb->read_uint32 != NULL) {
            uint32_t cap_hint = 0U;
            (void)sb->read_uint32(data, &cap_hint);
        }

        struct dijun_ir_freq_range ranges[DIJUN_IR_V1_MAX_FREQS];
        int n = dijun_ir_get_carrier_freqs(DIJUN_IR_V1_MAX_FREQS, ranges);
        if (n <= 0) {
            (void)sb->write_uint8(reply, 0U);
            return HDF_FAILURE;
        }
        if (!sb->write_uint8(reply, 1U) ||
            !sb->write_uint32(reply, (uint32_t)n) ||
            !sb->write_unpad_buf(reply, (const uint8_t *)ranges,
                                 (uint32_t)((size_t)n * sizeof(struct dijun_ir_freq_range)))) {
            return HDF_FAILURE;
        }
        return HDF_SUCCESS;
    }

    return HDF_ERR_NOT_SUPPORT;
}

static int32_t HdfConsumerIrDriverBind(struct HdfDeviceObject *deviceObject)
{
    if (deviceObject == NULL) {
        return HDF_ERR_INVALID_OBJECT;
    }
    struct dijun_consumerir_host_ctx *ctx =
        (struct dijun_consumerir_host_ctx *)calloc(1U, sizeof(*ctx));
    if (ctx == NULL) {
        return HDF_FAILURE;
    }
    ctx->io_service.Dispatch = ConsumerIrDriverDispatch;
    ctx->device_obj = deviceObject;
    ctx->v1_listen_fd = -1;
    resolve_hdf_sbuf_ops(&ctx->sbuf);

    if (ctx->sbuf.set_iface_desc != NULL) {
        (void)ctx->sbuf.set_iface_desc(deviceObject, CONSUMERIR_IFACE_DESC);
    }

    pthread_mutex_lock(&g_host_ctx_mu);
    g_host_ctx = ctx;
    pthread_mutex_unlock(&g_host_ctx_mu);

    deviceObject->service = &ctx->io_service;
    return HDF_SUCCESS;
}

static int32_t HdfConsumerIrDriverInit(struct HdfDeviceObject *deviceObject)
{
    (void)deviceObject;
    dijun_ir_set_inproc_sole_arbiter(1);
    /* BUG-IR-3G: Start ir.v1 single-channel hardware arbiter by default inside
     * resident consumerir_host unless explicitly disabled via DIJUN_IR_V1_EMBED=0. */
    pthread_mutex_lock(&g_host_ctx_mu);
    if (g_host_ctx != NULL) {
        try_start_v1_arbiter_locked(g_host_ctx);
    }
    pthread_mutex_unlock(&g_host_ctx_mu);
    return HDF_SUCCESS;
}

static void HdfConsumerIrDriverRelease(struct HdfDeviceObject *deviceObject)
{
    dijun_ir_set_inproc_sole_arbiter(0);
    struct dijun_consumerir_host_ctx *ctx = NULL;
    pthread_mutex_lock(&g_host_ctx_mu);
    ctx = g_host_ctx;
    g_host_ctx = NULL;
    pthread_mutex_unlock(&g_host_ctx_mu);

    if (deviceObject != NULL) {
        deviceObject->service = NULL;
    }
    if (ctx != NULL) {
        if (ctx->v1_thread_started) {
            __atomic_store_n(&ctx->v1_stop_flag, 1, __ATOMIC_RELEASE);
            if (ctx->v1_listen_fd >= 0) {
                (void)shutdown(ctx->v1_listen_fd, SHUT_RDWR);
            }
            pthread_join(ctx->v1_thread, NULL);
            ctx->v1_thread_started = 0;
        }
        if (ctx->v1_listen_fd >= 0) {
            close(ctx->v1_listen_fd);
            ctx->v1_listen_fd = -1;
        }
        free(ctx);
    }
}

static struct HdfDriverEntry g_consumerir_driver_entry = {
    .moduleVersion = 1,
    .moduleName    = "consumerir_interface_service",
    .Bind          = HdfConsumerIrDriverBind,
    .Init          = HdfConsumerIrDriverInit,
    .Release       = HdfConsumerIrDriverRelease,
};

/* Primary HDF driver descriptor exported by libconsumerir_driver.z.so */
__attribute__((visibility("default")))
struct HdfDriverEntry *driverDesc = &g_consumerir_driver_entry;

/* C HAL shim also exported for direct probe/service loading */
static int hal_ir_transmit(void *dev, int carrier_freq, const int *pattern, int pattern_len)
{
    (void)dev;
    int owns_v1 = 0;
    pthread_mutex_lock(&g_host_ctx_mu);
    if (g_host_ctx != NULL && g_host_ctx->v1_thread_started) {
        owns_v1 = 1;
    }
    pthread_mutex_unlock(&g_host_ctx_mu);

    if (!owns_v1) {
        int urc = dijun_ir_v1_client_transmit_chan(NULL, carrier_freq,
                                                   (const int32_t *)pattern, pattern_len,
                                                   DIJUN_IR_CHAN_NATIVE_HMOS, NULL);
        if (urc != -ENOENT && urc != -ECONNREFUSED) {
            return urc;
        }
    }
    return dijun_ir_transmit_serialized(carrier_freq, (const int32_t *)pattern, pattern_len,
                                        DIJUN_IR_CHAN_NATIVE_HMOS, NULL);
}

static int hal_ir_get_num_freqs(void *dev)
{
    (void)dev;
    return dijun_ir_get_num_carrier_freqs();
}

static int hal_ir_get_freqs(void *dev, size_t count, struct dijun_ir_freq_range *list)
{
    (void)dev;
    return dijun_ir_get_carrier_freqs(count, list);
}

static int hal_ir_close(void *dev)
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
    d->transmit = hal_ir_transmit;
    d->get_num_carrier_freqs = hal_ir_get_num_freqs;
    d->get_carrier_freqs = hal_ir_get_freqs;
    d->close_dev = hal_ir_close;
    *out_dev = d;
    return 0;
}
