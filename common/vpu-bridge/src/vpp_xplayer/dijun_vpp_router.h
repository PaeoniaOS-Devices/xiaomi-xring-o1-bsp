/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_vpp_router.h - Independent zero-copy VPP post-processing router (P2-3B).
 *
 * Implements hardware routing decisions verified in SPEC-03 section 3.1 with
 * zero links to closed-source vendor libraries (libgcbcore/libgpuprocessor/
 * libmifrc/libmisr/libmips) and zero VDSP dependency:
 *   1. CSC / Scale (VppXColorConvert): VC9000D PP0 / DPU RCH_V / VEU 2D.
 *      Odd resolutions ((w & 1) || (h & 1)) strictly refuse VEU and fall back
 *      to Mali GPU (PanVK/ANGLE).
 *   2. FRC (VIP9000 NPU VPMN): 4 exact tiers (1920x1088, 1088x1920, 1280x736,
 *      736x1280), validates me_<H>x<W>.nb (PowerMode=1/maxJob=1) and
 *      mc_<H>x<W>.nb (PowerMode=2/maxJob=2) VPMN magic headers.
 *   3. RS (VIP9000 NPU VPMN): 2x (1280x720, 720x1280, 960x544, 544x960) and
 *      3x (640x368, 368x640), validates sr_{2x,3x}_{y,uv}<W>x<H>.nb VPMN magic.
 *   4. AIE & SpatialDap plugin slots: reversible bypass / optional opencl loader /
 *      CB1 2.4 hook descriptors without implicit closed-source links.
 */
#ifndef DIJUN_VPP_ROUTER_H
#define DIJUN_VPP_ROUTER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_VPP_ROUTER_VERSION          "1.0.0-p2-3b"
#define DIJUN_VPP_DEFAULT_MODEL_DIR       "/vendor/etc/display"
#define DIJUN_VPP_DEFAULT_NNRT_LIB        "/vendor/lib64/libnpu_nnrt.so"
#define DIJUN_VPP_DEFAULT_OPENCL_LIB      "/vendor/lib64/libopencl_loader.so"
#define DIJUN_VPP_CONF_MAX_BYTES          8192u
#define DIJUN_VPP_PATH_MAX                256u
#define DIJUN_VPP_MAX_DIM                 16384u
#define DIJUN_VPP_VPMN_MAGIC_BYTES        4u
#define DIJUN_VPP_VPMN_MIN_HEADER_BYTES   64u /* VIP9000 NBG fixed header floor */

enum dijun_vpp_csc_policy {
    DIJUN_VPP_CSC_AUTO      = 0,
    DIJUN_VPP_CSC_PP0       = 1,
    DIJUN_VPP_CSC_DPU_RCH_V = 2,
    DIJUN_VPP_CSC_VEU       = 3,
    DIJUN_VPP_CSC_GPU       = 4,
    DIJUN_VPP_CSC_CPU       = 5,
};

enum dijun_vpp_npu_policy {
    DIJUN_VPP_NPU_OFF          = 0, /* Default safe bypass */
    DIJUN_VPP_NPU_STOCK        = 1, /* Preserve stock VPMN .nb routing descriptor */
    DIJUN_VPP_NPU_OSS          = 2, /* Route to P2-2 open-source npu-nnrt */
    DIJUN_VPP_NPU_OSS_FALLBACK = 3, /* Try oss npu-nnrt, degrade to stock/bypass if unavailable */
};

enum dijun_vpp_aie_policy {
    DIJUN_VPP_AIE_OFF    = 0, /* Default safe bypass */
    DIJUN_VPP_AIE_OPENCL = 1, /* Optional Mali OpenCL loader hook */
};

enum dijun_vpp_dyn_hdr_policy {
    DIJUN_VPP_DYN_HDR_OFF     = 0, /* Default safe bypass */
    DIJUN_VPP_DYN_HDR_CB1_24  = 1, /* Optional open CB1 2.4 hook */
    DIJUN_VPP_DYN_HDR_DPU_LUT = 2, /* Optional DPU PrePQ/PostPQ 3DLUT descriptor */
};

enum dijun_vpp_engine_id {
    DIJUN_VPP_ENGINE_BYPASS       = 0,
    DIJUN_VPP_ENGINE_VC9000D_PP0  = 1,
    DIJUN_VPP_ENGINE_DPU_RCH_V    = 2,
    DIJUN_VPP_ENGINE_DPU_VEU_2D   = 3,
    DIJUN_VPP_ENGINE_MALI_GPU     = 4,
    DIJUN_VPP_ENGINE_CPU          = 5,
    DIJUN_VPP_ENGINE_VIP9000_NPU  = 6,
    DIJUN_VPP_ENGINE_OSS_NPU_NNRT = 7,
    DIJUN_VPP_ENGINE_OPENCL_SLOT  = 8,
    DIJUN_VPP_ENGINE_CB1_24_SLOT  = 9,
    DIJUN_VPP_ENGINE_DPU_3DLUT    = 10,
};

enum dijun_vpp_reason {
    DIJUN_VPP_REASON_OK                 = 0,
    DIJUN_VPP_REASON_DISABLED           = 1,
    DIJUN_VPP_REASON_INVALID_DESC       = 2,
    DIJUN_VPP_REASON_ODD_VEU_FALLBACK   = 3,
    DIJUN_VPP_REASON_UNSUPPORTED_RES    = 4,
    DIJUN_VPP_REASON_MODEL_MISSING      = 5,
    DIJUN_VPP_REASON_MODEL_BAD_MAGIC    = 6,
    DIJUN_VPP_REASON_OSS_UNAVAILABLE    = 7,
    DIJUN_VPP_REASON_FALLBACK_GPU       = 8,
    DIJUN_VPP_REASON_FALLBACK_CPU       = 9,
};

typedef struct dijun_vpp_dmabuf_desc {
    int32_t  fd;
    uint32_t width;
    uint32_t height;
    uint32_t stride_bytes;
    uint32_t fourcc;
    uint64_t offset;
    uint64_t size;
    uint64_t alloc_size;
    bool     is_afbc;
} dijun_vpp_dmabuf_desc_t;

typedef struct dijun_vpp_csc_caps {
    bool pp0_capable;
    bool dpu_rch_v_capable;
    bool veu_capable;
    bool mali_gpu_capable;
} dijun_vpp_csc_caps_t;

typedef struct dijun_vpp_config {
    enum dijun_vpp_csc_policy  csc_policy;
    enum dijun_vpp_npu_policy  frc_policy;
    enum dijun_vpp_npu_policy  rs_policy;
    enum dijun_vpp_aie_policy  aie_policy;
    enum dijun_vpp_dyn_hdr_policy dyn_hdr_policy;
    bool oss_npu_nnrt_available;
    bool opencl_loader_available;
    bool cb1_24_available;
    char npu_model_dir[DIJUN_VPP_PATH_MAX];
    char npu_nnrt_lib[DIJUN_VPP_PATH_MAX];
    char opencl_loader_lib[DIJUN_VPP_PATH_MAX];
} dijun_vpp_config_t;

typedef struct dijun_vpp_nb_info {
    bool     exists;
    bool     valid_vpmn;
    uint64_t file_bytes;
    uint8_t  magic[4];
    uint8_t  power_mode;
    uint8_t  max_jobs;
    char     path[DIJUN_VPP_PATH_MAX];
} dijun_vpp_nb_info_t;

typedef struct dijun_vpp_decision {
    enum dijun_vpp_engine_id engine;
    enum dijun_vpp_reason    reason;
    bool zero_copy;
    bool rejected_odd_veu;
    bool degraded_bypass;
    bool vdsp_required; /* Always false per SPEC-03 */
    uint32_t scale_factor;
    dijun_vpp_nb_info_t stage0; /* FRC me / RS y */
    dijun_vpp_nb_info_t stage1; /* FRC mc / RS uv */
    char hook_target[DIJUN_VPP_PATH_MAX];
} dijun_vpp_decision_t;

typedef struct dijun_vpp_stats {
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
} dijun_vpp_stats_t;

typedef struct dijun_vpp_router dijun_vpp_router_t;

const char *dijun_vpp_engine_name(enum dijun_vpp_engine_id id);
const char *dijun_vpp_reason_name(enum dijun_vpp_reason reason);
const char *dijun_vpp_npu_policy_name(enum dijun_vpp_npu_policy p);

void dijun_vpp_config_default(dijun_vpp_config_t *cfg);
int  dijun_vpp_config_parse_buffer(const char *buf, size_t len, dijun_vpp_config_t *out_cfg);
int  dijun_vpp_config_load_file(const char *path, dijun_vpp_config_t *out_cfg);

bool dijun_vpp_validate_dmabuf_desc(const dijun_vpp_dmabuf_desc_t *desc);
bool dijun_vpp_frc_res_supported(uint32_t width, uint32_t height);
bool dijun_vpp_rs_res_supported(uint32_t width, uint32_t height, uint32_t scale_factor);

int  dijun_vpp_probe_vpmn_file(const char *path,
                               uint8_t power_mode,
                               uint8_t max_jobs,
                               dijun_vpp_nb_info_t *out_info);

dijun_vpp_router_t *dijun_vpp_router_create(const dijun_vpp_config_t *opt_cfg);
void dijun_vpp_router_destroy(dijun_vpp_router_t *router);
int  dijun_vpp_router_set_config(dijun_vpp_router_t *router, const dijun_vpp_config_t *cfg);
int  dijun_vpp_router_get_config(const dijun_vpp_router_t *router, dijun_vpp_config_t *out_cfg);
int  dijun_vpp_router_get_stats(const dijun_vpp_router_t *router, dijun_vpp_stats_t *out_stats);

int  dijun_vpp_route_csc(dijun_vpp_router_t *router,
                         const dijun_vpp_dmabuf_desc_t *src,
                         const dijun_vpp_dmabuf_desc_t *dst,
                         const dijun_vpp_csc_caps_t *caps,
                         dijun_vpp_decision_t *out_decision);

int  dijun_vpp_route_frc(dijun_vpp_router_t *router,
                         const dijun_vpp_dmabuf_desc_t *src,
                         dijun_vpp_decision_t *out_decision);

int  dijun_vpp_route_rs(dijun_vpp_router_t *router,
                        const dijun_vpp_dmabuf_desc_t *src,
                        uint32_t scale_factor,
                        dijun_vpp_decision_t *out_decision);

int  dijun_vpp_route_aie(dijun_vpp_router_t *router,
                         const dijun_vpp_dmabuf_desc_t *src,
                         dijun_vpp_decision_t *out_decision);

int  dijun_vpp_route_dyn_hdr(dijun_vpp_router_t *router,
                          const dijun_vpp_dmabuf_desc_t *src,
                          dijun_vpp_decision_t *out_decision);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_VPP_ROUTER_H */
