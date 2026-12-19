/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_npu_oss_xring_binding.c - Direct pure C11 binding from
 * libdijun_npu_oss_backend to #255 libxring_npu_nnrt (xring-npu-ctl engine).
 *
 * When compiled with -DDIJUN_NPU_WITH_XRING_NNRT=1, binds directly to
 * xring_npu_session_exec_hw_nbg / xring_npu_vip_calc_sizes / xring_npu_mock_dev.
 * When compiled standalone without libxring_npu_nnrt, returns -ENOSYS cleanly.
 */
#define _GNU_SOURCE
#include "dijun_npu_oss_backend.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef DIJUN_NPU_WITH_XRING_NNRT

#include "xring_npu_nbg.h"
#include "xring_npu_nnrt.h"
#include "xring_npu_runtime.h"
#include "xring_npu_vip_linker.h"

struct xring_oss_binding_ctx {
    bool                      use_mock;
    bool                      allow_any_target;
    bool                      inject_ts_hw_glitch;
    char                      dev_root[256];
    struct xring_npu_mock_dev mock;
    struct xring_npu_dev_ops  mock_ops;
    struct xring_npu_dev_ops  wrapped_ops;
    struct xring_npu_session *sess;
};

static uint32_t probe_real_dev_nodes(const char *dev_root)
{
    static const struct {
        const char *rel;
        uint32_t    bit;
    } kNodes[] = {
        { "hpc-cdev",          (1u << 0) },
        { "hpc-rpmsg",         (1u << 1) },
        { "hpc-heap",          (1u << 2) },
        { "ocm-buf",           (1u << 4) },
        { "npu_freq_qos_min",  (1u << 5) },
        { "dma_heap/system",   (1u << 6) },
        { "xr_dmabuf_helper",  (1u << 7) },
    };
    const char *root = (dev_root && dev_root[0]) ? dev_root : "/dev";
    uint32_t mask = 0u;
    for (size_t i = 0u; i < sizeof(kNodes) / sizeof(kNodes[0]); i++) {
        char p[320];
        int n = snprintf(p, sizeof(p), "%s/%s", root, kNodes[i].rel);
        if (n > 0 && (size_t)n < sizeof(p) && access(p, R_OK) == 0) {
            mask |= kNodes[i].bit;
        }
    }
    return mask;
}

static int64_t glitch_mock_read(void *raw, int fd, void *buf, size_t len)
{
    struct xring_oss_binding_ctx *b = (struct xring_oss_binding_ctx *)raw;
    int64_t n = b->mock_ops.read_fn(b->mock_ops.user_ctx, fd, buf, len);
    if (n >= (int64_t)sizeof(struct xring_npu_rpmsg_rsp_hdr) &&
        b->inject_ts_hw_glitch &&
        len >= XRING_NPU_RPMSG_SILICON_RX_BYTES) {
        struct xring_npu_rpmsg_rsp_hdr hdr;
        memcpy(&hdr, buf, sizeof(hdr));
        /* Real #267 silicon wall-clock glitch vector: ts_hw=148.598576s > ts_recv=814.5us */
        hdr.ts_recv_lo = 0u;
        hdr.ts_recv_hi = 814540u;
        hdr.ts_fw_lo   = 0u;
        hdr.ts_fw_hi   = 805750u;
        hdr.ts_hw_lo   = 148u;
        hdr.ts_hw_hi   = 598576386u;
        memcpy(buf, &hdr, sizeof(hdr));
    }
    return n;
}

static int xring_oss_probe(void *raw, struct dijun_npu_oss_probe_info *out_info)
{
    struct xring_oss_binding_ctx *b = (struct xring_oss_binding_ctx *)raw;
    struct xring_npu_device_info dinfo;
    int rc;

    if (!b || !b->sess || !out_info) {
        return -EINVAL;
    }
    memset(&dinfo, 0, sizeof(dinfo));
    rc = xring_npu_session_probe_info(b->sess, &dinfo);
    if (rc != 0) {
        return rc;
    }
    memset(out_info, 0, sizeof(*out_info));
    out_info->dev_open_mask = dinfo.dev_open_mask;
    out_info->core_count = dinfo.core_count;
    out_info->peak_tops_int8 = dinfo.peak_tops_int8;
    out_info->voted_freq_hz = dinfo.voted_freq_hz;
    out_info->sysfs_max_freq_hz = dinfo.sysfs_max_freq_hz;
    out_info->temp_mc = dinfo.temp_mc;
    out_info->powered_on = dinfo.powered_on;
    out_info->wakelock_held = dinfo.wakelock_held;
    if (b->use_mock) {
        if (out_info->dev_open_mask == 0u) {
            out_info->dev_open_mask = 0x000000f7u;
        }
        out_info->engine_ready = true;
    } else {
        uint32_t real_mask = probe_real_dev_nodes(b->dev_root);
        out_info->dev_open_mask |= real_mask;
        /* Mandatory 5 execution nodes: hpc-cdev, hpc-rpmsg, hpc-heap, dma_heap/system, xr_dmabuf_helper */
        out_info->engine_ready = ((out_info->dev_open_mask & 0x000000c7u) == 0x000000c7u);
    }
    return 0;
}

static int xring_oss_check_model(void *raw, const uint8_t *nbg_buf, size_t nbg_len,
                                 struct dijun_npu_oss_model_meta *out_meta)
{
    struct xring_oss_binding_ctx *b = (struct xring_oss_binding_ctx *)raw;
    struct xring_npu_vip_hw_cfg hw_cfg;
    struct xring_npu_nbg_info info;
    struct xring_npu_vip_mem_sizes sizes;
    uint32_t lflags = 0u;
    int rc;

    if (!b || !nbg_buf || !out_meta) {
        return -EINVAL;
    }
    memset(&hw_cfg, 0, sizeof(hw_cfg));
    memset(&info, 0, sizeof(info));
    memset(&sizes, 0, sizeof(sizes));
    xring_npu_vip_hw_cfg_o1_default(&hw_cfg);
    if (b->allow_any_target) {
        lflags |= XRING_NPU_VIP_LINK_F_ALLOW_ANY_TGT;
    }

    rc = xring_npu_vip_calc_sizes(nbg_buf, nbg_len, &hw_cfg, lflags, &info, &sizes);
    if (rc != 0) {
        return rc;
    }
    if (info.input_count == 0u || info.input_count > DIJUN_NPU_OSS_MAX_IN_TENSORS ||
        info.output_count == 0u || info.output_count > DIJUN_NPU_OSS_MAX_OUT_TENSORS) {
        return -ENOTSUP;
    }

    memset(out_meta, 0, sizeof(*out_meta));
    out_meta->hw_target = info.hw_target;
    out_meta->format_ver = info.version;
    out_meta->input_count = info.input_count;
    out_meta->output_count = info.output_count;
    for (uint32_t i = 0u; i < info.input_count; i++) {
        out_meta->in_bytes[i] = info.inputs[i].byte_size;
    }
    for (uint32_t j = 0u; j < info.output_count; j++) {
        out_meta->out_bytes[j] = info.outputs[j].byte_size;
    }
    out_meta->exact_sizes_known = true;
    return 0;
}

static int xring_oss_exec_nbg(void *raw,
                              const uint8_t *nbg_buf, size_t nbg_len,
                              enum dijun_npu_oss_perf_level perf_level,
                              uint32_t priority,
                              uint32_t ddr_freq_mhz,
                              uint32_t num_inputs,
                              const struct dijun_npu_oss_io_slice *inputs,
                              uint32_t num_outputs,
                              const struct dijun_npu_oss_out_slice *outputs,
                              struct dijun_npu_oss_exec_res *out_res)
{
    struct xring_oss_binding_ctx *b = (struct xring_oss_binding_ctx *)raw;
    struct xring_npu_hw_io_slice x_in[DIJUN_NPU_OSS_MAX_IN_TENSORS];
    struct xring_npu_hw_out_slice x_out[DIJUN_NPU_OSS_MAX_OUT_TENSORS];
    struct xring_npu_vip_link_opts lopts;
    struct xring_npu_hw_nbg_exec_req req;
    struct xring_npu_hw_exec_result xres;
    int rc;

    if (!b || !b->sess || !nbg_buf || !inputs || !outputs || !out_res) {
        return -EINVAL;
    }
    if (num_inputs == 0u || num_inputs > DIJUN_NPU_OSS_MAX_IN_TENSORS ||
        num_outputs == 0u || num_outputs > DIJUN_NPU_OSS_MAX_OUT_TENSORS) {
        return -EINVAL;
    }

    for (uint32_t i = 0u; i < num_inputs; i++) {
        x_in[i].in_data = inputs[i].data;
        x_in[i].in_len = inputs[i].len;
    }
    for (uint32_t j = 0u; j < num_outputs; j++) {
        x_out[j].out_data = outputs[j].data;
        x_out[j].out_len = outputs[j].len;
    }

    memset(&lopts, 0, sizeof(lopts));
    if (b->allow_any_target) {
        lopts.flags |= XRING_NPU_VIP_LINK_F_ALLOW_ANY_TGT;
    }

    memset(&req, 0, sizeof(req));
    req.nbg_buf = nbg_buf;
    req.nbg_len = nbg_len;
    req.link_opts = &lopts;
    req.perf_level = (enum xring_npu_perf_level)perf_level;
    req.priority = priority;
    req.ddr_freq = ddr_freq_mhz;
    req.num_inputs = num_inputs;
    req.num_outputs = num_outputs;
    req.inputs = x_in;
    req.outputs = x_out;

    memset(&xres, 0, sizeof(xres));
    rc = xring_npu_session_exec_hw_nbg(b->sess, &req, &xres);
    if (rc != 0) {
        return rc;
    }

    memset(out_res, 0, sizeof(*out_res));
    out_res->stream_id = xres.stream_id;
    out_res->task_id = xres.task_id;
    out_res->fw_status = xres.fw_status;
    out_res->voted_freq_hz = xres.voted_freq_hz;
    out_res->ts_recv = xres.ts_recv;
    out_res->ts_fw = xres.ts_fw;
    out_res->ts_hw = xres.ts_hw;
    out_res->hw_time_us = xres.hw_time_us;
    return 0;
}

static int xring_oss_set_freq(void *raw, enum dijun_npu_oss_perf_level perf_level,
                              uint32_t explicit_hz, uint32_t *out_applied_hz)
{
    struct xring_oss_binding_ctx *b = (struct xring_oss_binding_ctx *)raw;
    if (!b || !b->sess) {
        return -EINVAL;
    }
    return xring_npu_session_set_freq(b->sess,
                                      (enum xring_npu_perf_level)perf_level,
                                      explicit_hz, out_applied_hz);
}

static int xring_oss_release_idle(void *raw, bool force_now, bool *out_released)
{
    struct xring_oss_binding_ctx *b = (struct xring_oss_binding_ctx *)raw;
    if (!b || !b->sess) {
        return -EINVAL;
    }
    return xring_npu_session_release_idle(b->sess, force_now, out_released);
}

static void xring_oss_destroy(void *raw)
{
    struct xring_oss_binding_ctx *b = (struct xring_oss_binding_ctx *)raw;
    if (!b) {
        return;
    }
    if (b->sess) {
        (void)xring_npu_session_destroy(b->sess);
        b->sess = NULL;
    }
    if (b->use_mock) {
        xring_npu_mock_dev_destroy(&b->mock);
    }
    free(b);
}

static int fwd_open(void *raw, const char *p, int f)
{
    struct xring_oss_binding_ctx *b = (struct xring_oss_binding_ctx *)raw;
    return b->mock_ops.open_fn(b->mock_ops.user_ctx, p, f);
}
static int fwd_close(void *raw, int fd)
{
    struct xring_oss_binding_ctx *b = (struct xring_oss_binding_ctx *)raw;
    return b->mock_ops.close_fn(b->mock_ops.user_ctx, fd);
}
static int fwd_ioctl(void *raw, int fd, uint32_t req, void *arg)
{
    struct xring_oss_binding_ctx *b = (struct xring_oss_binding_ctx *)raw;
    return b->mock_ops.ioctl_fn(b->mock_ops.user_ctx, fd, req, arg);
}
static int64_t fwd_write(void *raw, int fd, const void *buf, size_t len)
{
    struct xring_oss_binding_ctx *b = (struct xring_oss_binding_ctx *)raw;
    return b->mock_ops.write_fn(b->mock_ops.user_ctx, fd, buf, len);
}
static uint64_t fwd_now_ms(void *raw)
{
    struct xring_oss_binding_ctx *b = (struct xring_oss_binding_ctx *)raw;
    return b->mock_ops.now_ms_fn(b->mock_ops.user_ctx);
}
static void fwd_sleep_us(void *raw, uint32_t us)
{
    struct xring_oss_binding_ctx *b = (struct xring_oss_binding_ctx *)raw;
    b->mock_ops.sleep_us_fn(b->mock_ops.user_ctx, us);
}
static void *fwd_mmap(void *raw, int fd, size_t len)
{
    struct xring_oss_binding_ctx *b = (struct xring_oss_binding_ctx *)raw;
    return b->mock_ops.mmap_fn(b->mock_ops.user_ctx, fd, len);
}
static int fwd_munmap(void *raw, void *addr, size_t len)
{
    struct xring_oss_binding_ctx *b = (struct xring_oss_binding_ctx *)raw;
    return b->mock_ops.munmap_fn(b->mock_ops.user_ctx, addr, len);
}

int dijun_npu_oss_bind_xring_nnrt(const struct dijun_npu_xring_bind_cfg *cfg,
                                  struct dijun_npu_oss_ops *out_ops)
{
    struct xring_oss_binding_ctx *b;
    struct xring_npu_session_cfg scfg;
    int rc;

    if (!out_ops) {
        return -EINVAL;
    }
    memset(out_ops, 0, sizeof(*out_ops));

    b = (struct xring_oss_binding_ctx *)calloc(1u, sizeof(*b));
    if (!b) {
        return -ENOMEM;
    }

    b->use_mock = cfg ? cfg->use_mock : false;
    b->allow_any_target = cfg ? cfg->allow_any_target : false;
    b->inject_ts_hw_glitch = (cfg && cfg->use_mock && cfg->inject_ts_hw_glitch);
    {
        const char *dr = (cfg && cfg->dev_root && cfg->dev_root[0]) ? cfg->dev_root : "/dev";
        size_t dlen = strlen(dr);
        if (dlen >= sizeof(b->dev_root)) {
            free(b);
            return -ENAMETOOLONG;
        }
        memcpy(b->dev_root, dr, dlen + 1u);
    }

    memset(&scfg, 0, sizeof(scfg));
    if (cfg) {
        scfg.dev_root = cfg->dev_root;
        scfg.sysfs_devfreq_dir = cfg->sysfs_devfreq_dir;
        scfg.idle_grace_ms = cfg->idle_grace_ms;
    }

    if (b->use_mock) {
        rc = xring_npu_mock_dev_init(&b->mock);
        if (rc != 0) {
            free(b);
            return rc;
        }
        xring_npu_mock_dev_ops(&b->mock, &b->mock_ops);
        if (b->inject_ts_hw_glitch) {
            b->wrapped_ops.user_ctx = b;
            b->wrapped_ops.open_fn = fwd_open;
            b->wrapped_ops.close_fn = fwd_close;
            b->wrapped_ops.ioctl_fn = fwd_ioctl;
            b->wrapped_ops.read_fn = glitch_mock_read;
            b->wrapped_ops.write_fn = fwd_write;
            b->wrapped_ops.now_ms_fn = fwd_now_ms;
            b->wrapped_ops.sleep_us_fn = fwd_sleep_us;
            b->wrapped_ops.mmap_fn = fwd_mmap;
            b->wrapped_ops.munmap_fn = fwd_munmap;
            scfg.ops = &b->wrapped_ops;
        } else {
            scfg.ops = &b->mock_ops;
        }
    }

    rc = xring_npu_session_create(&scfg, &b->sess);
    if (rc != 0) {
        if (b->use_mock) {
            xring_npu_mock_dev_destroy(&b->mock);
        }
        free(b);
        return rc;
    }

    out_ops->ctx = b;
    out_ops->probe_fn = xring_oss_probe;
    out_ops->check_model_fn = xring_oss_check_model;
    out_ops->exec_nbg_fn = xring_oss_exec_nbg;
    out_ops->set_freq_fn = xring_oss_set_freq;
    out_ops->release_idle_fn = xring_oss_release_idle;
    out_ops->destroy_fn = xring_oss_destroy;
    return 0;
}

#else /* !DIJUN_NPU_WITH_XRING_NNRT */

int dijun_npu_oss_bind_xring_nnrt(const struct dijun_npu_xring_bind_cfg *cfg,
                                  struct dijun_npu_oss_ops *out_ops)
{
    (void)cfg;
    if (out_ops) {
        memset(out_ops, 0, sizeof(*out_ops));
    }
    return -ENOSYS;
}

#endif /* DIJUN_NPU_WITH_XRING_NNRT */
