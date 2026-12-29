/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_vpp_router.c - Zero-copy VPP post-processing router (P2-3B).
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "dijun_vpp_router.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

struct dijun_vpp_router {
    pthread_mutex_t mu;
    dijun_vpp_config_t cfg;
    uint64_t csc_requests;
    uint64_t csc_pp0;
    uint64_t csc_rch_v;
    uint64_t csc_veu;
    uint64_t csc_odd_veu_rejected;
    uint64_t csc_gpu_fallback;
    uint64_t frc_requests;
    uint64_t frc_active;
    uint64_t frc_bypass;
    uint64_t rs_requests;
    uint64_t rs_active;
    uint64_t rs_bypass;
    uint64_t aie_requests;
    uint64_t dyn_hdr_requests;
    uint64_t dmabuf_rejects;
};

static bool vpp_path_has_traversal(const char *path)
{
    if (!path || path[0] == '\0') return true;
    const char *p = path;
    while (*p != '\0') {
        if (p[0] == '.' && p[1] == '.' &&
            (p == path || p[-1] == '/') &&
            (p[2] == '/' || p[2] == '\0')) {
            return true;
        }
        p++;
    }
    return false;
}

const char *dijun_vpp_engine_name(enum dijun_vpp_engine_id id)
{
    switch (id) {
    case DIJUN_VPP_ENGINE_BYPASS:       return "bypass";
    case DIJUN_VPP_ENGINE_VC9000D_PP0:  return "vc9000d_pp0";
    case DIJUN_VPP_ENGINE_DPU_RCH_V:    return "dpu_rch_v";
    case DIJUN_VPP_ENGINE_DPU_VEU_2D:   return "dpu_veu_2d";
    case DIJUN_VPP_ENGINE_MALI_GPU:     return "mali_gpu";
    case DIJUN_VPP_ENGINE_CPU:          return "cpu";
    case DIJUN_VPP_ENGINE_VIP9000_NPU:  return "vip9000_npu";
    case DIJUN_VPP_ENGINE_OSS_NPU_NNRT: return "oss_npu_nnrt";
    case DIJUN_VPP_ENGINE_OPENCL_SLOT:  return "opencl_slot";
    case DIJUN_VPP_ENGINE_CB1_24_SLOT:  return "cb1_24_slot";
    case DIJUN_VPP_ENGINE_DPU_3DLUT:    return "dpu_3dlut";
    default:                            return "unknown";
    }
}

const char *dijun_vpp_reason_name(enum dijun_vpp_reason reason)
{
    switch (reason) {
    case DIJUN_VPP_REASON_OK:               return "ok";
    case DIJUN_VPP_REASON_DISABLED:         return "disabled";
    case DIJUN_VPP_REASON_INVALID_DESC:     return "invalid_desc";
    case DIJUN_VPP_REASON_ODD_VEU_FALLBACK: return "odd_veu_fallback_gpu";
    case DIJUN_VPP_REASON_UNSUPPORTED_RES:  return "unsupported_res";
    case DIJUN_VPP_REASON_MODEL_MISSING:    return "model_missing";
    case DIJUN_VPP_REASON_MODEL_BAD_MAGIC:  return "model_bad_magic";
    case DIJUN_VPP_REASON_OSS_UNAVAILABLE:  return "oss_unavailable";
    case DIJUN_VPP_REASON_FALLBACK_GPU:     return "fallback_gpu";
    case DIJUN_VPP_REASON_FALLBACK_CPU:     return "fallback_cpu";
    default:                                return "unknown";
    }
}

const char *dijun_vpp_npu_policy_name(enum dijun_vpp_npu_policy p)
{
    switch (p) {
    case DIJUN_VPP_NPU_OFF:          return "off";
    case DIJUN_VPP_NPU_STOCK:        return "stock";
    case DIJUN_VPP_NPU_OSS:          return "oss";
    case DIJUN_VPP_NPU_OSS_FALLBACK: return "oss-fallback";
    default:                         return "unknown";
    }
}

void dijun_vpp_config_default(dijun_vpp_config_t *cfg)
{
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    cfg->csc_policy = DIJUN_VPP_CSC_AUTO;
    cfg->frc_policy = DIJUN_VPP_NPU_OFF;
    cfg->rs_policy = DIJUN_VPP_NPU_OFF;
    cfg->aie_policy = DIJUN_VPP_AIE_OFF;
    cfg->dyn_hdr_policy = DIJUN_VPP_DYN_HDR_OFF;
    cfg->oss_npu_nnrt_available = false;
    cfg->opencl_loader_available = false;
    cfg->cb1_24_available = false;
    (void)snprintf(cfg->npu_model_dir, sizeof(cfg->npu_model_dir), "%s", DIJUN_VPP_DEFAULT_MODEL_DIR);
    (void)snprintf(cfg->npu_nnrt_lib, sizeof(cfg->npu_nnrt_lib), "%s", DIJUN_VPP_DEFAULT_NNRT_LIB);
    (void)snprintf(cfg->opencl_loader_lib, sizeof(cfg->opencl_loader_lib), "%s", DIJUN_VPP_DEFAULT_OPENCL_LIB);
}

static bool parse_npu_policy(const char *val, enum dijun_vpp_npu_policy *out)
{
    if (strcmp(val, "off") == 0) { *out = DIJUN_VPP_NPU_OFF; return true; }
    if (strcmp(val, "stock") == 0) { *out = DIJUN_VPP_NPU_STOCK; return true; }
    if (strcmp(val, "oss") == 0) { *out = DIJUN_VPP_NPU_OSS; return true; }
    if (strcmp(val, "oss-fallback") == 0) { *out = DIJUN_VPP_NPU_OSS_FALLBACK; return true; }
    return false;
}

static char *trim_inplace(char *s)
{
    while (*s != '\0' && isspace((unsigned char)*s)) s++;
    size_t n = strlen(s);
    while (n > 0u && isspace((unsigned char)s[n - 1u])) s[--n] = '\0';
    return s;
}

int dijun_vpp_config_parse_buffer(const char *buf, size_t len, dijun_vpp_config_t *out_cfg)
{
    if (!buf || !out_cfg) return -EINVAL;
    if (len > DIJUN_VPP_CONF_MAX_BYTES) return -E2BIG;
    if (len > 0u && memchr(buf, '\0', len) != NULL) return -EINVAL;

    dijun_vpp_config_t cfg;
    dijun_vpp_config_default(&cfg);

    size_t pos = 0u;
    while (pos < len) {
        size_t start = pos;
        while (pos < len && buf[pos] != '\n') pos++;
        size_t end = pos;
        if (pos < len && buf[pos] == '\n') pos++;
        if (end > start && buf[end - 1u] == '\r') end--;

        char line[512];
        size_t ll = end - start;
        if (ll >= sizeof(line)) return -EINVAL;
        memcpy(line, buf + start, ll);
        line[ll] = '\0';

        char *t = trim_inplace(line);
        if (t[0] == '\0' || t[0] == '#') continue;

        char *eq = strchr(t, '=');
        if (!eq) return -EINVAL;
        *eq = '\0';
        char *key = trim_inplace(t);
        char *val = trim_inplace(eq + 1);

        if (strcmp(key, "DIJUN_VPP_CSC_ENGINE") == 0) {
            if (strcmp(val, "auto") == 0) cfg.csc_policy = DIJUN_VPP_CSC_AUTO;
            else if (strcmp(val, "pp0") == 0) cfg.csc_policy = DIJUN_VPP_CSC_PP0;
            else if (strcmp(val, "dpu_rch_v") == 0) cfg.csc_policy = DIJUN_VPP_CSC_DPU_RCH_V;
            else if (strcmp(val, "veu") == 0) cfg.csc_policy = DIJUN_VPP_CSC_VEU;
            else if (strcmp(val, "gpu") == 0) cfg.csc_policy = DIJUN_VPP_CSC_GPU;
            else if (strcmp(val, "cpu") == 0) cfg.csc_policy = DIJUN_VPP_CSC_CPU;
            else return -EINVAL;
        } else if (strcmp(key, "DIJUN_VPP_FRC_POLICY") == 0) {
            if (!parse_npu_policy(val, &cfg.frc_policy)) return -EINVAL;
        } else if (strcmp(key, "DIJUN_VPP_RS_POLICY") == 0) {
            if (!parse_npu_policy(val, &cfg.rs_policy)) return -EINVAL;
        } else if (strcmp(key, "DIJUN_VPP_AIE_POLICY") == 0) {
            if (strcmp(val, "off") == 0) cfg.aie_policy = DIJUN_VPP_AIE_OFF;
            else if (strcmp(val, "opencl") == 0) cfg.aie_policy = DIJUN_VPP_AIE_OPENCL;
            else return -EINVAL;
        } else if (strcmp(key, "DIJUN_VPP_DYN_HDR_POLICY") == 0) {
            if (strcmp(val, "off") == 0) cfg.dyn_hdr_policy = DIJUN_VPP_DYN_HDR_OFF;
            else if (strcmp(val, "cb1_24") == 0) cfg.dyn_hdr_policy = DIJUN_VPP_DYN_HDR_CB1_24;
            else if (strcmp(val, "dpu_lut") == 0) cfg.dyn_hdr_policy = DIJUN_VPP_DYN_HDR_DPU_LUT;
            else return -EINVAL;
        } else if (strcmp(key, "DIJUN_VPP_NPU_MODEL_DIR") == 0) {
            if (strlen(val) >= sizeof(cfg.npu_model_dir) || vpp_path_has_traversal(val)) return -EINVAL;
            memcpy(cfg.npu_model_dir, val, strlen(val) + 1u);
        } else if (strcmp(key, "DIJUN_VPP_NPU_NNRT_LIB") == 0) {
            if (strlen(val) >= sizeof(cfg.npu_nnrt_lib) || vpp_path_has_traversal(val)) return -EINVAL;
            memcpy(cfg.npu_nnrt_lib, val, strlen(val) + 1u);
        } else if (strcmp(key, "DIJUN_VPP_OPENCL_LOADER_LIB") == 0) {
            if (strlen(val) >= sizeof(cfg.opencl_loader_lib) || vpp_path_has_traversal(val)) return -EINVAL;
            memcpy(cfg.opencl_loader_lib, val, strlen(val) + 1u);
        }
        /* Ignore unrelated keys so callers may share vpu_engine.conf seamlessly. */
    }

    *out_cfg = cfg;
    return 0;
}

int dijun_vpp_config_load_file(const char *path, dijun_vpp_config_t *out_cfg)
{
    if (!path || !out_cfg || vpp_path_has_traversal(path)) return -EINVAL;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -errno;
    struct stat sb;
    if (fstat(fd, &sb) != 0 || !S_ISREG(sb.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    if (sb.st_size < 0 || (uint64_t)sb.st_size > DIJUN_VPP_CONF_MAX_BYTES) {
        close(fd);
        return -E2BIG;
    }
    char buf[DIJUN_VPP_CONF_MAX_BYTES + 1u];
    size_t want = (size_t)sb.st_size;
    size_t got = 0u;
    while (got < want) {
        ssize_t n = read(fd, buf + got, want - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            int err = -errno;
            close(fd);
            return err;
        }
        if (n == 0) break;
        got += (size_t)n;
    }
    close(fd);
    buf[got] = '\0';
    return dijun_vpp_config_parse_buffer(buf, got, out_cfg);
}

bool dijun_vpp_validate_dmabuf_desc(const dijun_vpp_dmabuf_desc_t *desc)
{
    if (!desc) return false;
    if (desc->fd < 0) return false;
    if (desc->width == 0u || desc->height == 0u ||
        desc->width > DIJUN_VPP_MAX_DIM || desc->height > DIJUN_VPP_MAX_DIM) {
        return false;
    }
    if (desc->fourcc == 0u) return false;
    if (desc->stride_bytes < desc->width) return false;
    if (desc->size == 0u || desc->alloc_size == 0u) return false;
    if (desc->offset > desc->alloc_size || desc->size > desc->alloc_size - desc->offset) {
        return false;
    }
    return true;
}

/* Exact 4-tier FRC resolution whitelist verified in SPEC-03 section 3.1 (MIFRC::isSupport). */
bool dijun_vpp_frc_res_supported(uint32_t width, uint32_t height)
{
    return (width == 1920u && height == 1088u) ||
           (width == 1088u && height == 1920u) ||
           (width == 1280u && height == 736u)  ||
           (width == 736u  && height == 1280u);
}

/* Exact RS resolution whitelists verified in SPEC-03 section 3.1 (libmisr.so). */
bool dijun_vpp_rs_res_supported(uint32_t width, uint32_t height, uint32_t scale_factor)
{
    if (scale_factor == 2u) {
        return (width == 1280u && height == 720u)  ||
               (width == 720u  && height == 1280u) ||
               (width == 960u  && height == 544u)  ||
               (width == 544u  && height == 960u);
    }
    if (scale_factor == 3u) {
        return (width == 640u && height == 368u) ||
               (width == 368u && height == 640u);
    }
    return false;
}

int dijun_vpp_probe_vpmn_file(const char *path,
                              uint8_t power_mode,
                              uint8_t max_jobs,
                              dijun_vpp_nb_info_t *out_info)
{
    if (!path || !out_info) return -EINVAL;
    memset(out_info, 0, sizeof(*out_info));
    out_info->power_mode = power_mode;
    out_info->max_jobs = max_jobs;
    if (vpp_path_has_traversal(path)) return -EINVAL;
    if (strlen(path) >= sizeof(out_info->path)) return -ENAMETOOLONG;
    memcpy(out_info->path, path, strlen(path) + 1u);

    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -errno;

    struct stat sb;
    if (fstat(fd, &sb) != 0 || !S_ISREG(sb.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    out_info->exists = true;
    if (sb.st_size < (off_t)DIJUN_VPP_VPMN_MIN_HEADER_BYTES) {
        close(fd);
        return -EBADMSG;
    }
    out_info->file_bytes = (uint64_t)sb.st_size;

    uint8_t hdr[8] = {0};
    size_t got = 0u;
    while (got < sizeof(hdr)) {
        ssize_t n = read(fd, hdr + got, sizeof(hdr) - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            int err = -errno;
            close(fd);
            return err;
        }
        if (n == 0) break;
        got += (size_t)n;
    }
    close(fd);
    if (got != sizeof(hdr)) return -EBADMSG;

    memcpy(out_info->magic, hdr, DIJUN_VPP_VPMN_MAGIC_BYTES);
    uint32_t ver_le = (uint32_t)hdr[4] |
                      ((uint32_t)hdr[5] << 8) |
                      ((uint32_t)hdr[6] << 16) |
                      ((uint32_t)hdr[7] << 24);
    /* Magic 56 50 4D 4E == "VPMN" (VeriSilicon VIP9000 NBG offline model) with non-zero version. */
    if (hdr[0] == 0x56u && hdr[1] == 0x50u && hdr[2] == 0x4Du && hdr[3] == 0x4Eu && ver_le != 0u) {
        out_info->valid_vpmn = true;
        return 0;
    }
    return -EBADMSG;
}

dijun_vpp_router_t *dijun_vpp_router_create(const dijun_vpp_config_t *opt_cfg)
{
    if (opt_cfg) {
        if (vpp_path_has_traversal(opt_cfg->npu_model_dir) ||
            vpp_path_has_traversal(opt_cfg->npu_nnrt_lib) ||
            vpp_path_has_traversal(opt_cfg->opencl_loader_lib)) {
            errno = EINVAL;
            return NULL;
        }
    }
    dijun_vpp_router_t *r = calloc(1u, sizeof(*r));
    if (!r) return NULL;
    if (pthread_mutex_init(&r->mu, NULL) != 0) {
        free(r);
        return NULL;
    }
    if (opt_cfg) {
        r->cfg = *opt_cfg;
        r->cfg.npu_model_dir[sizeof(r->cfg.npu_model_dir) - 1u] = '\0';
        r->cfg.npu_nnrt_lib[sizeof(r->cfg.npu_nnrt_lib) - 1u] = '\0';
        r->cfg.opencl_loader_lib[sizeof(r->cfg.opencl_loader_lib) - 1u] = '\0';
    } else {
        dijun_vpp_config_default(&r->cfg);
    }
    return r;
}

void dijun_vpp_router_destroy(dijun_vpp_router_t *router)
{
    if (!router) return;
    pthread_mutex_destroy(&router->mu);
    free(router);
}

int dijun_vpp_router_set_config(dijun_vpp_router_t *router, const dijun_vpp_config_t *cfg)
{
    if (!router || !cfg) return -EINVAL;
    if (vpp_path_has_traversal(cfg->npu_model_dir) ||
        vpp_path_has_traversal(cfg->npu_nnrt_lib) ||
        vpp_path_has_traversal(cfg->opencl_loader_lib)) {
        return -EINVAL;
    }
    pthread_mutex_lock(&router->mu);
    router->cfg = *cfg;
    router->cfg.npu_model_dir[sizeof(router->cfg.npu_model_dir) - 1u] = '\0';
    router->cfg.npu_nnrt_lib[sizeof(router->cfg.npu_nnrt_lib) - 1u] = '\0';
    router->cfg.opencl_loader_lib[sizeof(router->cfg.opencl_loader_lib) - 1u] = '\0';
    pthread_mutex_unlock(&router->mu);
    return 0;
}

int dijun_vpp_router_get_config(const dijun_vpp_router_t *router, dijun_vpp_config_t *out_cfg)
{
    if (!router || !out_cfg) return -EINVAL;
    pthread_mutex_lock(&((dijun_vpp_router_t *)router)->mu);
    *out_cfg = router->cfg;
    pthread_mutex_unlock(&((dijun_vpp_router_t *)router)->mu);
    return 0;
}

int dijun_vpp_router_get_stats(const dijun_vpp_router_t *router, dijun_vpp_stats_t *out_stats)
{
    if (!router || !out_stats) return -EINVAL;
    out_stats->csc_requests         = __atomic_load_n(&router->csc_requests, __ATOMIC_RELAXED);
    out_stats->csc_pp0              = __atomic_load_n(&router->csc_pp0, __ATOMIC_RELAXED);
    out_stats->csc_rch_v            = __atomic_load_n(&router->csc_rch_v, __ATOMIC_RELAXED);
    out_stats->csc_veu              = __atomic_load_n(&router->csc_veu, __ATOMIC_RELAXED);
    out_stats->csc_odd_veu_rejected = __atomic_load_n(&router->csc_odd_veu_rejected, __ATOMIC_RELAXED);
    out_stats->csc_gpu_fallback     = __atomic_load_n(&router->csc_gpu_fallback, __ATOMIC_RELAXED);
    out_stats->frc_requests         = __atomic_load_n(&router->frc_requests, __ATOMIC_RELAXED);
    out_stats->frc_active           = __atomic_load_n(&router->frc_active, __ATOMIC_RELAXED);
    out_stats->frc_bypass           = __atomic_load_n(&router->frc_bypass, __ATOMIC_RELAXED);
    out_stats->rs_requests          = __atomic_load_n(&router->rs_requests, __ATOMIC_RELAXED);
    out_stats->rs_active            = __atomic_load_n(&router->rs_active, __ATOMIC_RELAXED);
    out_stats->rs_bypass            = __atomic_load_n(&router->rs_bypass, __ATOMIC_RELAXED);
    out_stats->aie_requests         = __atomic_load_n(&router->aie_requests, __ATOMIC_RELAXED);
    out_stats->dyn_hdr_requests        = __atomic_load_n(&router->dyn_hdr_requests, __ATOMIC_RELAXED);
    out_stats->dmabuf_rejects       = __atomic_load_n(&router->dmabuf_rejects, __ATOMIC_RELAXED);
    return 0;
}

static bool has_odd_dim(const dijun_vpp_dmabuf_desc_t *d)
{
    return ((d->width & 1u) != 0u) || ((d->height & 1u) != 0u);
}

int dijun_vpp_route_csc(dijun_vpp_router_t *router,
                        const dijun_vpp_dmabuf_desc_t *src,
                        const dijun_vpp_dmabuf_desc_t *dst,
                        const dijun_vpp_csc_caps_t *caps,
                        dijun_vpp_decision_t *out_decision)
{
    if (!router || !out_decision) return -EINVAL;
    memset(out_decision, 0, sizeof(*out_decision));
    out_decision->vdsp_required = false;
    __atomic_fetch_add(&router->csc_requests, 1u, __ATOMIC_RELAXED);

    if (!dijun_vpp_validate_dmabuf_desc(src) || !dijun_vpp_validate_dmabuf_desc(dst) || !caps) {
        __atomic_fetch_add(&router->dmabuf_rejects, 1u, __ATOMIC_RELAXED);
        out_decision->engine = DIJUN_VPP_ENGINE_BYPASS;
        out_decision->reason = DIJUN_VPP_REASON_INVALID_DESC;
        out_decision->degraded_bypass = true;
        return -EINVAL;
    }

    dijun_vpp_config_t cfg;
    pthread_mutex_lock(&router->mu);
    cfg = router->cfg;
    pthread_mutex_unlock(&router->mu);

    const bool odd = has_odd_dim(src) || has_odd_dim(dst);

    if (cfg.csc_policy == DIJUN_VPP_CSC_CPU) {
        out_decision->engine = DIJUN_VPP_ENGINE_CPU;
        out_decision->reason = DIJUN_VPP_REASON_OK;
        return 0;
    }
    if (cfg.csc_policy == DIJUN_VPP_CSC_GPU) {
        out_decision->engine = caps->mali_gpu_capable ? DIJUN_VPP_ENGINE_MALI_GPU : DIJUN_VPP_ENGINE_CPU;
        out_decision->reason = caps->mali_gpu_capable ? DIJUN_VPP_REASON_OK : DIJUN_VPP_REASON_FALLBACK_CPU;
        out_decision->zero_copy = caps->mali_gpu_capable;
        return 0;
    }

    /* Priority order in auto mode: VC9000D PP0 -> DPU RCH_V -> DPU VEU 2D (even only) -> Mali GPU -> CPU. */
    if ((cfg.csc_policy == DIJUN_VPP_CSC_AUTO || cfg.csc_policy == DIJUN_VPP_CSC_PP0) &&
        caps->pp0_capable) {
        out_decision->engine = DIJUN_VPP_ENGINE_VC9000D_PP0;
        out_decision->reason = DIJUN_VPP_REASON_OK;
        out_decision->zero_copy = true;
        __atomic_fetch_add(&router->csc_pp0, 1u, __ATOMIC_RELAXED);
        return 0;
    }
    if ((cfg.csc_policy == DIJUN_VPP_CSC_AUTO || cfg.csc_policy == DIJUN_VPP_CSC_DPU_RCH_V) &&
        caps->dpu_rch_v_capable) {
        out_decision->engine = DIJUN_VPP_ENGINE_DPU_RCH_V;
        out_decision->reason = DIJUN_VPP_REASON_OK;
        out_decision->zero_copy = true;
        __atomic_fetch_add(&router->csc_rch_v, 1u, __ATOMIC_RELAXED);
        return 0;
    }
    if (cfg.csc_policy == DIJUN_VPP_CSC_AUTO || cfg.csc_policy == DIJUN_VPP_CSC_VEU) {
        if (caps->veu_capable || cfg.csc_policy == DIJUN_VPP_CSC_VEU) {
            if (odd) {
                /* Hardware rule from SPEC-03 3.1: VEU rejects odd resolutions -> Mali GPU fallback. */
                out_decision->rejected_odd_veu = true;
                __atomic_fetch_add(&router->csc_odd_veu_rejected, 1u, __ATOMIC_RELAXED);
                if (caps->mali_gpu_capable) {
                    __atomic_fetch_add(&router->csc_gpu_fallback, 1u, __ATOMIC_RELAXED);
                    out_decision->engine = DIJUN_VPP_ENGINE_MALI_GPU;
                    out_decision->reason = DIJUN_VPP_REASON_ODD_VEU_FALLBACK;
                    out_decision->zero_copy = true;
                    (void)snprintf(out_decision->hook_target, sizeof(out_decision->hook_target),
                                   "%s", "PanVK/ANGLE");
                } else {
                    out_decision->engine = DIJUN_VPP_ENGINE_CPU;
                    out_decision->reason = DIJUN_VPP_REASON_FALLBACK_CPU;
                    out_decision->degraded_bypass = true;
                }
                return 0;
            }
            if (caps->veu_capable) {
                out_decision->engine = DIJUN_VPP_ENGINE_DPU_VEU_2D;
                out_decision->reason = DIJUN_VPP_REASON_OK;
                out_decision->zero_copy = true;
                __atomic_fetch_add(&router->csc_veu, 1u, __ATOMIC_RELAXED);
                return 0;
            }
        }
    }

    if (caps->mali_gpu_capable) {
        out_decision->engine = DIJUN_VPP_ENGINE_MALI_GPU;
        out_decision->reason = DIJUN_VPP_REASON_FALLBACK_GPU;
        out_decision->zero_copy = true;
        __atomic_fetch_add(&router->csc_gpu_fallback, 1u, __ATOMIC_RELAXED);
        (void)snprintf(out_decision->hook_target, sizeof(out_decision->hook_target),
                       "%s", "PanVK/ANGLE");
        return 0;
    }

    out_decision->engine = DIJUN_VPP_ENGINE_CPU;
    out_decision->reason = DIJUN_VPP_REASON_FALLBACK_CPU;
    out_decision->degraded_bypass = true;
    return 0;
}

static void decide_npu_backend(enum dijun_vpp_npu_policy pol,
                               const dijun_vpp_config_t *cfg,
                               dijun_vpp_decision_t *dec)
{
    if (pol == DIJUN_VPP_NPU_STOCK) {
        dec->engine = DIJUN_VPP_ENGINE_VIP9000_NPU;
        dec->reason = DIJUN_VPP_REASON_OK;
        dec->zero_copy = true;
        return;
    }
    if (pol == DIJUN_VPP_NPU_OSS || pol == DIJUN_VPP_NPU_OSS_FALLBACK) {
        if (cfg->oss_npu_nnrt_available) {
            dec->engine = DIJUN_VPP_ENGINE_OSS_NPU_NNRT;
            dec->reason = DIJUN_VPP_REASON_OK;
            dec->zero_copy = true;
            (void)snprintf(dec->hook_target, sizeof(dec->hook_target), "%s", cfg->npu_nnrt_lib);
            return;
        }
        if (pol == DIJUN_VPP_NPU_OSS_FALLBACK) {
            dec->engine = DIJUN_VPP_ENGINE_VIP9000_NPU;
            dec->reason = DIJUN_VPP_REASON_OSS_UNAVAILABLE;
            dec->zero_copy = true;
            return;
        }
        dec->engine = DIJUN_VPP_ENGINE_BYPASS;
        dec->reason = DIJUN_VPP_REASON_OSS_UNAVAILABLE;
        dec->degraded_bypass = true;
    }
}

int dijun_vpp_route_frc(dijun_vpp_router_t *router,
                        const dijun_vpp_dmabuf_desc_t *src,
                        dijun_vpp_decision_t *out_decision)
{
    if (!router || !out_decision) return -EINVAL;
    memset(out_decision, 0, sizeof(*out_decision));
    out_decision->vdsp_required = false;
    __atomic_fetch_add(&router->frc_requests, 1u, __ATOMIC_RELAXED);

    if (!dijun_vpp_validate_dmabuf_desc(src)) {
        __atomic_fetch_add(&router->dmabuf_rejects, 1u, __ATOMIC_RELAXED);
        __atomic_fetch_add(&router->frc_bypass, 1u, __ATOMIC_RELAXED);
        out_decision->engine = DIJUN_VPP_ENGINE_BYPASS;
        out_decision->reason = DIJUN_VPP_REASON_INVALID_DESC;
        out_decision->degraded_bypass = true;
        return -EINVAL;
    }

    dijun_vpp_config_t cfg;
    pthread_mutex_lock(&router->mu);
    cfg = router->cfg;
    pthread_mutex_unlock(&router->mu);

    if (cfg.frc_policy == DIJUN_VPP_NPU_OFF) {
        out_decision->engine = DIJUN_VPP_ENGINE_BYPASS;
        out_decision->reason = DIJUN_VPP_REASON_DISABLED;
        __atomic_fetch_add(&router->frc_bypass, 1u, __ATOMIC_RELAXED);
        return 0;
    }
    if (!dijun_vpp_frc_res_supported(src->width, src->height)) {
        out_decision->engine = DIJUN_VPP_ENGINE_BYPASS;
        out_decision->reason = DIJUN_VPP_REASON_UNSUPPORTED_RES;
        out_decision->degraded_bypass = true;
        __atomic_fetch_add(&router->frc_bypass, 1u, __ATOMIC_RELAXED);
        return 0;
    }

    /* SPEC-03 3.1 exact filename pattern: me_<H>x<W>.nb (PM=1, maxJob=1), mc_<H>x<W>.nb (PM=2, maxJob=2). */
    char me_path[DIJUN_VPP_PATH_MAX];
    char mc_path[DIJUN_VPP_PATH_MAX];
    int n0 = snprintf(me_path, sizeof(me_path), "%s/me_%ux%u.nb", cfg.npu_model_dir, src->height, src->width);
    int n1 = snprintf(mc_path, sizeof(mc_path), "%s/mc_%ux%u.nb", cfg.npu_model_dir, src->height, src->width);
    if (n0 < 0 || (size_t)n0 >= sizeof(me_path) || n1 < 0 || (size_t)n1 >= sizeof(mc_path)) {
        out_decision->engine = DIJUN_VPP_ENGINE_BYPASS;
        out_decision->reason = DIJUN_VPP_REASON_MODEL_MISSING;
        out_decision->degraded_bypass = true;
        __atomic_fetch_add(&router->frc_bypass, 1u, __ATOMIC_RELAXED);
        return 0;
    }

    int r0 = dijun_vpp_probe_vpmn_file(me_path, 1u, 1u, &out_decision->stage0);
    int r1 = dijun_vpp_probe_vpmn_file(mc_path, 2u, 2u, &out_decision->stage1);
    if (r0 != 0 || r1 != 0 || !out_decision->stage0.valid_vpmn || !out_decision->stage1.valid_vpmn) {
        bool any_bad_magic = (out_decision->stage0.exists && !out_decision->stage0.valid_vpmn) ||
                             (out_decision->stage1.exists && !out_decision->stage1.valid_vpmn);
        out_decision->engine = DIJUN_VPP_ENGINE_BYPASS;
        out_decision->reason = any_bad_magic ? DIJUN_VPP_REASON_MODEL_BAD_MAGIC : DIJUN_VPP_REASON_MODEL_MISSING;
        out_decision->degraded_bypass = true;
        __atomic_fetch_add(&router->frc_bypass, 1u, __ATOMIC_RELAXED);
        return 0;
    }

    decide_npu_backend(cfg.frc_policy, &cfg, out_decision);
    if (out_decision->degraded_bypass) {
        __atomic_fetch_add(&router->frc_bypass, 1u, __ATOMIC_RELAXED);
    } else {
        __atomic_fetch_add(&router->frc_active, 1u, __ATOMIC_RELAXED);
    }
    return 0;
}

int dijun_vpp_route_rs(dijun_vpp_router_t *router,
                       const dijun_vpp_dmabuf_desc_t *src,
                       uint32_t scale_factor,
                       dijun_vpp_decision_t *out_decision)
{
    if (!router || !out_decision) return -EINVAL;
    memset(out_decision, 0, sizeof(*out_decision));
    out_decision->vdsp_required = false;
    out_decision->scale_factor = scale_factor;
    __atomic_fetch_add(&router->rs_requests, 1u, __ATOMIC_RELAXED);

    if (!dijun_vpp_validate_dmabuf_desc(src)) {
        __atomic_fetch_add(&router->dmabuf_rejects, 1u, __ATOMIC_RELAXED);
        __atomic_fetch_add(&router->rs_bypass, 1u, __ATOMIC_RELAXED);
        out_decision->engine = DIJUN_VPP_ENGINE_BYPASS;
        out_decision->reason = DIJUN_VPP_REASON_INVALID_DESC;
        out_decision->degraded_bypass = true;
        return -EINVAL;
    }

    dijun_vpp_config_t cfg;
    pthread_mutex_lock(&router->mu);
    cfg = router->cfg;
    pthread_mutex_unlock(&router->mu);

    if (cfg.rs_policy == DIJUN_VPP_NPU_OFF) {
        out_decision->engine = DIJUN_VPP_ENGINE_BYPASS;
        out_decision->reason = DIJUN_VPP_REASON_DISABLED;
        __atomic_fetch_add(&router->rs_bypass, 1u, __ATOMIC_RELAXED);
        return 0;
    }
    if (!dijun_vpp_rs_res_supported(src->width, src->height, scale_factor)) {
        out_decision->engine = DIJUN_VPP_ENGINE_BYPASS;
        out_decision->reason = DIJUN_VPP_REASON_UNSUPPORTED_RES;
        out_decision->degraded_bypass = true;
        __atomic_fetch_add(&router->rs_bypass, 1u, __ATOMIC_RELAXED);
        return 0;
    }

    /* SPEC-03 3.1 exact filename pattern: sr_{2x,3x}_{y,uv}<W>x<H>.nb. */
    char y_path[DIJUN_VPP_PATH_MAX];
    char uv_path[DIJUN_VPP_PATH_MAX];
    int n0 = snprintf(y_path, sizeof(y_path), "%s/sr_%ux_y%ux%u.nb",
                      cfg.npu_model_dir, scale_factor, src->width, src->height);
    int n1 = snprintf(uv_path, sizeof(uv_path), "%s/sr_%ux_uv%ux%u.nb",
                      cfg.npu_model_dir, scale_factor, src->width, src->height);
    if (n0 < 0 || (size_t)n0 >= sizeof(y_path) || n1 < 0 || (size_t)n1 >= sizeof(uv_path)) {
        out_decision->engine = DIJUN_VPP_ENGINE_BYPASS;
        out_decision->reason = DIJUN_VPP_REASON_MODEL_MISSING;
        out_decision->degraded_bypass = true;
        __atomic_fetch_add(&router->rs_bypass, 1u, __ATOMIC_RELAXED);
        return 0;
    }

    int r0 = dijun_vpp_probe_vpmn_file(y_path, 1u, 1u, &out_decision->stage0);
    int r1 = dijun_vpp_probe_vpmn_file(uv_path, 1u, 1u, &out_decision->stage1);
    if (r0 != 0 || r1 != 0 || !out_decision->stage0.valid_vpmn || !out_decision->stage1.valid_vpmn) {
        bool any_bad_magic = (out_decision->stage0.exists && !out_decision->stage0.valid_vpmn) ||
                             (out_decision->stage1.exists && !out_decision->stage1.valid_vpmn);
        out_decision->engine = DIJUN_VPP_ENGINE_BYPASS;
        out_decision->reason = any_bad_magic ? DIJUN_VPP_REASON_MODEL_BAD_MAGIC : DIJUN_VPP_REASON_MODEL_MISSING;
        out_decision->degraded_bypass = true;
        __atomic_fetch_add(&router->rs_bypass, 1u, __ATOMIC_RELAXED);
        return 0;
    }

    decide_npu_backend(cfg.rs_policy, &cfg, out_decision);
    if (out_decision->degraded_bypass) {
        __atomic_fetch_add(&router->rs_bypass, 1u, __ATOMIC_RELAXED);
    } else {
        __atomic_fetch_add(&router->rs_active, 1u, __ATOMIC_RELAXED);
    }
    return 0;
}

int dijun_vpp_route_aie(dijun_vpp_router_t *router,
                        const dijun_vpp_dmabuf_desc_t *src,
                        dijun_vpp_decision_t *out_decision)
{
    if (!router || !out_decision) return -EINVAL;
    memset(out_decision, 0, sizeof(*out_decision));
    out_decision->vdsp_required = false;
    __atomic_fetch_add(&router->aie_requests, 1u, __ATOMIC_RELAXED);

    if (!dijun_vpp_validate_dmabuf_desc(src)) {
        __atomic_fetch_add(&router->dmabuf_rejects, 1u, __ATOMIC_RELAXED);
        out_decision->engine = DIJUN_VPP_ENGINE_BYPASS;
        out_decision->reason = DIJUN_VPP_REASON_INVALID_DESC;
        out_decision->degraded_bypass = true;
        return -EINVAL;
    }

    dijun_vpp_config_t cfg;
    pthread_mutex_lock(&router->mu);
    cfg = router->cfg;
    pthread_mutex_unlock(&router->mu);

    if (cfg.aie_policy == DIJUN_VPP_AIE_OPENCL) {
        if (cfg.opencl_loader_available) {
            out_decision->engine = DIJUN_VPP_ENGINE_OPENCL_SLOT;
            out_decision->reason = DIJUN_VPP_REASON_OK;
            out_decision->zero_copy = true;
            (void)snprintf(out_decision->hook_target, sizeof(out_decision->hook_target),
                           "%s", cfg.opencl_loader_lib);
            return 0;
        }
        out_decision->engine = DIJUN_VPP_ENGINE_BYPASS;
        out_decision->reason = DIJUN_VPP_REASON_OSS_UNAVAILABLE;
        out_decision->degraded_bypass = true;
        return 0;
    }
    out_decision->engine = DIJUN_VPP_ENGINE_BYPASS;
    out_decision->reason = DIJUN_VPP_REASON_DISABLED;
    return 0;
}

int dijun_vpp_route_dyn_hdr(dijun_vpp_router_t *router,
                         const dijun_vpp_dmabuf_desc_t *src,
                         dijun_vpp_decision_t *out_decision)
{
    if (!router || !out_decision) return -EINVAL;
    memset(out_decision, 0, sizeof(*out_decision));
    out_decision->vdsp_required = false;
    __atomic_fetch_add(&router->dyn_hdr_requests, 1u, __ATOMIC_RELAXED);

    if (!dijun_vpp_validate_dmabuf_desc(src)) {
        __atomic_fetch_add(&router->dmabuf_rejects, 1u, __ATOMIC_RELAXED);
        out_decision->engine = DIJUN_VPP_ENGINE_BYPASS;
        out_decision->reason = DIJUN_VPP_REASON_INVALID_DESC;
        out_decision->degraded_bypass = true;
        return -EINVAL;
    }

    dijun_vpp_config_t cfg;
    pthread_mutex_lock(&router->mu);
    cfg = router->cfg;
    pthread_mutex_unlock(&router->mu);

    if (cfg.dyn_hdr_policy == DIJUN_VPP_DYN_HDR_CB1_24) {
        if (cfg.cb1_24_available) {
            out_decision->engine = DIJUN_VPP_ENGINE_CB1_24_SLOT;
            out_decision->reason = DIJUN_VPP_REASON_OK;
            out_decision->zero_copy = true;
            (void)snprintf(out_decision->hook_target, sizeof(out_decision->hook_target),
                           "%s", "libdijun_cb1_dyn_hdr.so");
            return 0;
        }
        out_decision->engine = DIJUN_VPP_ENGINE_BYPASS;
        out_decision->reason = DIJUN_VPP_REASON_OSS_UNAVAILABLE;
        out_decision->degraded_bypass = true;
        return 0;
    }
    if (cfg.dyn_hdr_policy == DIJUN_VPP_DYN_HDR_DPU_LUT) {
        out_decision->engine = DIJUN_VPP_ENGINE_DPU_3DLUT;
        out_decision->reason = DIJUN_VPP_REASON_OK;
        out_decision->zero_copy = true;
        (void)snprintf(out_decision->hook_target, sizeof(out_decision->hook_target),
                       "%s", "dpu_prepq_3dlut");
        return 0;
    }
    out_decision->engine = DIJUN_VPP_ENGINE_BYPASS;
    out_decision->reason = DIJUN_VPP_REASON_DISABLED;
    return 0;
}
