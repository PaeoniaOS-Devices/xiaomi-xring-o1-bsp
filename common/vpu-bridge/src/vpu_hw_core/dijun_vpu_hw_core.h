/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * dijun_vpu_hw_core.h - Decoupled XRING O1 VC8000D/VC8000E Hardware Core API
 *
 * Task: W44-VPU-V2-IMPL (offline build)
 *
 * Implements Layer A of SPEC-VPU-V2-FULL-THROTTLE:
 *   - Pure hardware state machines & register structures
 *   - ZERO socket / sendmsg / recvmsg / IPC symbols
 *   - 5-lock strict partial order (st->mu -> sess->op_mu -> {vdec_lifecycle_mu
 *     | venc_lifecycle_mu | sess->buf_mu}), zero global hw_mu!
 *   - Per-thread DmabufInit(1) + per-session memmap_fd + 34-slot zero-copy pool
 * ============================================================================ */

#ifndef DIJUN_VPU_HW_CORE_H
#define DIJUN_VPU_HW_CORE_H

#include "dijun_vpu_codec_sw.h"
#include "../vpu_oss_bridge/dijun_vpu_oss_bridge.h"

#include <pthread.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_VPU_HW_MAX_DPB_BUFS     24u
#define DIJUN_VPU_HW_RING_CAP         64u
#define DIJUN_VPU_ENC_IOVA_CACHE_CAP  16u
#define DIJUN_VPU_FD_MMAP_CACHE_CAP   8u
#define DIJUN_VPU_MAX_CUVA_BYTES      128u

enum dijun_vpu_enc_engine {
    DIJUN_ENC_ENGINE_SW_CAVLC   = 0,
    DIJUN_ENC_ENGINE_HW_VC8000E = 1,
    DIJUN_ENC_ENGINE_OSS_VCMD   = 2,
};

enum dijun_vpu_dec_engine {
    DIJUN_DEC_ENGINE_NONE       = 0,
    DIJUN_DEC_ENGINE_HW_VC8000D = 1,
    DIJUN_DEC_ENGINE_OSS_VCMD   = 2,
};

enum dijun_ext_buf_state {
    EXT_BUF_FREE            = 0,
    EXT_BUF_REGISTERED      = 1, /* dup fd + MEMMAP_IOVA done; awaiting VCDecAddBuffer */
    EXT_BUF_IN_DECODER      = 2, /* Submitted to InputQueue; HW may DMA write; NO unmap/close */
    EXT_BUF_OWNED_BY_CLIENT = 3, /* Emitted by VCDecNextPicture; awaiting RETURN_OUT_BUF */
    EXT_BUF_RETIRING        = 4, /* Old generation awaiting client return + InputQueueReset */
};

struct dijun_ext_out_slot {
    enum dijun_ext_buf_state state;
    uint32_t pool_gen;
    uint32_t buf_id;
    uint32_t refcnt;
    int      local_fd;
    int      consumed_called;
    uint8_t  in_hw_queue; /* MOD04-R3: 1 iff VCDecAddBuffer succeeded on live hw_dec_inst & not yet popped */
    uint64_t iova;
    uint32_t size;
    uint32_t stride_bytes;
    uint32_t chroma_stride;
    uint32_t slice_height;
    uint32_t color_format;
    uint32_t flags;
    uint8_t *dmta_map; /* W49F BUG-GFX-05: Persistent 4KB DMTA v4 tail mapping */
    /* F5 P0-2: Per-slot DMTA v4 fingerprint to skip redundant 50MB DMA_BUF_IOCTL_SYNC */
    uint8_t  dmta_valid;
    uint8_t  dmta_vui_present;
    uint8_t  dmta_vui_primaries;
    uint8_t  dmta_vui_transfer;
    uint8_t  dmta_vui_matrix;
    uint8_t  dmta_vui_full_range;
    uint8_t  dmta_hdr_type;
    uint8_t  dmta_is_dyn_hdr_rpu;
    uint32_t dmta_out_fmt;
    uint32_t dmta_crop_x;
    uint32_t dmta_crop_y;
    uint32_t dmta_crop_w;
    uint32_t dmta_crop_h;
    uint32_t dmta_slice_h;
    uint32_t dmta_rpu_len;
    uint64_t dmta_rpu_hash;
    struct dijun_dwl_linear_mem dwl_desc; /* virtual_address=NULL, bus_address=iova */
    uint8_t  saved_dec_pic[DIJUN_VCDEC_PIC_PPU_SIZE];
};

static inline void dijun_fill_pp0_buf_array(uint8_t out[DIJUN_VCDEC_PP_BUF_ARRAY_BYTES],
                                            const struct dijun_dwl_linear_mem *m)
{
    memset(out, 0, DIJUN_VCDEC_PP_BUF_ARRAY_BYTES);
    if (m) {
        memcpy(out, m, DIJUN_VCDEC_PP_BUF_STRIDE_BYTES);
    }
}

struct dijun_vpu_pts_entry {
    uint32_t pic_id;
    int      valid;
    int      is_idr;
    int64_t  pts;
    uint64_t seq;
};

struct dijun_vpu_rpu_entry {
    uint32_t pic_id;
    int      valid;
    int64_t  pts;
    uint32_t len;
    uint8_t  data[DIJUN_VPU_MAX_RPU_BYTES];
};

struct dijun_vpu_bs_scan_info {
    int      has_param;
    int      has_vcl;
    int      has_idr;
    uint32_t vcl_count;
    uint32_t parsed_w;
    uint32_t parsed_h;
    uint32_t bit_depth;
    uint8_t  sps_valid;
    uint8_t  profile_idc;
    uint8_t  chroma_format_idc;
    uint8_t  frame_mbs_only;
    uint8_t  vui_present;
    uint8_t  color_primaries;
    uint8_t  transfer_char;
    uint8_t  matrix_coeffs;
    uint8_t  full_range;
    uint8_t  hdr_type; /* 0=none, 1=HDR10(MDCV/CLL), 2=HDR_VIVID(CUVA T.35) */
    uint32_t rpu_offset;
    uint32_t rpu_len;
    uint32_t cuva_len;
    uint8_t  cuva_data[DIJUN_VPU_MAX_CUVA_BYTES];
};

struct dijun_enc_iova_cache_slot {
    int      valid;
    uint64_t dev_id;
    uint64_t ino_id;
    size_t   size;
    int      flag;
    int      dup_fd;
    uint64_t iova;
    uint64_t last_seq;
};

struct dijun_fd_mmap_cache_slot {
    int      valid;
    uint64_t dev_id;
    uint64_t ino_id;
    int      prot;
    void    *map_ptr;
    size_t   map_sz;
    uint64_t last_seq;
};

/* Pluggable OS4 VPU Userspace Driver Ops (dlopen/dlsym on device or Mock Silicon on Host) */
struct dijun_vpu_hw_ops {
    /* libvpucommon.so */
    void    *(*dmabuf_init)(int sec_mode);
    void     (*dmabuf_exit)(pthread_t tid, pid_t pid);
    int      (*dmabuf_map_iova)(int fd, int flag, size_t size, uint64_t *out_iova, const char *name);
    int      (*dmabuf_unmap_iova)(int fd, int flag);

    /* libvpuenc.so + libvpusdk.so */
    uint32_t    (*vcenc_get_client_type)(int codec_format);
    uint32_t    (*enc_asic_get_hw_id)(uint32_t client_type, const void *ewl);
    const void *(*enc_asic_get_cfg)(uint32_t client_type, const void *ewl);
    uint32_t    (*vcenc_get_max_width)(const void *asic_cfg, uint32_t codec_format);
    void       *(*ewl_init)(const void *param);
    int32_t     (*ewl_release)(const void *inst);
    int32_t     (*ewl_malloc_linear)(const void *inst, uint32_t size, uint32_t align, void *info);
    void        (*ewl_free_linear)(const void *inst, void *info);
    int32_t     (*init_gop_configs)(int gop_size, uint8_t *cml, void *gop_cfg,
                                    uint8_t *gop_cfg_offset, int b_frame_qp_delta);
    int32_t     (*vcenc_init)(const void *cfg, void **inst, const void *ewl);
    int32_t     (*vcenc_release)(void *inst);
    int32_t     (*vcenc_get_coding)(void *inst, void *cfg);
    int32_t     (*vcenc_set_coding)(void *inst, const void *cfg);
    int32_t     (*vcenc_get_rc)(void *inst, void *cfg);
    int32_t     (*vcenc_set_rc)(void *inst, const void *cfg);
    int32_t     (*vcenc_get_preproc)(void *inst, void *cfg);
    int32_t     (*vcenc_set_preproc)(void *inst, const void *cfg);
    int32_t     (*vcenc_strm_start)(void *inst, const void *in, void *out);
    int32_t     (*vcenc_strm_encode)(void *inst, const void *in, void *out, void *cb1, void *cb2);
    int32_t     (*vcenc_strm_end)(void *inst, void *in, void *out);

    /* libvpudec.so */
    int      (*vcdec_cores)(void);
    void    *(*dwl_init)(const void *param);
    int32_t  (*dwl_release)(const void *inst);
    uint32_t (*dwl_read_hw_build_id)(const void *inst, uint32_t core_id);
    int32_t  (*dwl_get_hw_features)(const void *inst, uint32_t client_type, const void **out_feat);
    int32_t  (*dwl_malloc_linear)(const void *inst, uint32_t size, struct dijun_dwl_linear_mem *info);
    void     (*dwl_free_linear)(const void *inst, struct dijun_dwl_linear_mem *info);
    int32_t  (*vcdec_init)(void **inst, const void *cfg);
    void     (*vcdec_release)(void *inst);
    int32_t  (*vcdec_decode)(void *inst, void *out, const void *in);
    int32_t  (*vcdec_get_info)(void *inst, void *info);
    int32_t  (*vcdec_set_info)(void *inst, const void *cfg);
    int32_t  (*vcdec_set_out_buf_info)(void *inst, struct dijun_dwl_linear_mem *buf, const void *fmt_info);
    int32_t  (*vcdec_get_buf_info)(void *inst, void *buf_info);
    int32_t  (*vcdec_add_buffer)(void *inst, struct dijun_dwl_linear_mem *buf);
    int32_t  (*vcdec_next_picture)(void *inst, void *pic, uint32_t end_of_stream);
    int32_t  (*vcdec_pic_consumed)(void *inst, void *pic);
    int32_t  (*vcdec_abort)(void *inst);
    int32_t  (*vcdec_abort_after)(void *inst);
    int32_t  (*vcdec_end_of_stream)(void *inst);
    int32_t  (*dwl_reserve_cmdbuf)(const void *inst, const void *client_info, uint32_t *cmdbuf_id);
    int32_t  (*dwl_release_cmdbuf)(const void *inst, uint32_t cmdbuf_id);
    int      dwl_cmdbuf_required;
};

typedef void (*dijun_vpu_log_fn)(const char *msg);

enum dijun_vpu_thermal_action {
    DIJUN_VPU_THERM_ACTION_NONE           = 0,
    DIJUN_VPU_THERM_ACTION_CLAMP_BITRATE  = 1, /* L2: cap high-spec bitrate <= 120 Mbps */
    DIJUN_VPU_THERM_ACTION_THROTTLE_FPS   = 2, /* L3: cap bitrate <= 60 Mbps & step down fps */
    DIJUN_VPU_THERM_ACTION_STOP_RECORDING = 3, /* L4 / critical overheat: graceful stop (-ESHUTDOWN) */
};

struct dijun_vpu_thermal_snapshot {
    uint32_t proto_version;
    uint8_t  valid;
    uint8_t  thermd_alive;
    int      overall_level;
    int32_t  soc_temp_mc;
    int32_t  skin_temp_mc;
    int32_t  batt_temp_mc;
    uint64_t seq;
    uint64_t timestamp_ms;
};

struct dijun_vpu_dyn_hdr_rpu_info {
    uint8_t  valid;
    uint8_t  has_start_code;
    uint8_t  has_nal_hdr;
    uint8_t  crc_checked;
    uint8_t  crc_ok;
    uint8_t  rpu_prefix;
    uint8_t  rpu_type;
    uint16_t rpu_format;
    uint8_t  vdr_rpu_profile;
    uint8_t  ext_mapping_idc_0_4;
    uint8_t  disable_residual_flag;
    uint8_t  detected_profile; /* 5, 70 (7 MEL), 71 (7 FEL), 81 (8.1), 84 (8.4), or 0 unknown */
    uint32_t rbsp_len;
    uint32_t crc32_expected;
    uint32_t crc32_actual;
};

struct dijun_vpu_hw_ctx {
    /* Level 3a & Level 3b fine-grained lifecycle locks (ZERO global hw_mu!) */
    pthread_mutex_t vdec_lifecycle_mu;
    pthread_mutex_t venc_lifecycle_mu;
    pthread_mutex_t thermal_mu;

    struct dijun_vpu_sys_ops sys_ops;
    struct dijun_vpu_hw_ops  hw_ops;
    dijun_vpu_log_fn         log_fn;

    int      in_process_preflight; /* 1 = run smoke directly (Host ASan/TSan), 0 = fork child */
    int      os4_loaded;
    int      fuses_probed;
    int      hw_vdec_usable;
    int      hw_venc_usable;

    struct dijun_vpu_probe_resp_v2 cached_caps;

    /* Wave C2: dijun_xring_thermd DTPC-v1 hard thermal protection state */
    char     thermal_ceiling_path[256];
    int      thermal_has_injected;
    struct dijun_vpu_thermal_snapshot thermal_snap;
    int64_t  thermal_last_mtime_sec;
    int64_t  thermal_last_mtime_nsec;
    uint64_t thermal_last_ino;
    uint64_t thermal_last_size;
    uint64_t thermal_last_check_ns;
    int      thermal_last_enoent;
    uint64_t thermal_disk_reads;
    uint64_t thermal_clamps;
    uint64_t thermal_throttles;
    uint64_t thermal_stops;
    uint32_t thermal_last_action;
    uint32_t thermal_last_eff_bitrate;
    uint32_t thermal_last_eff_fps;

    uint64_t zerocopy_enc_frames;
    uint64_t zerocopy_dec_frames;
    uint64_t repack_dec_frames;
    uint64_t sw_fallback_frames;
    uint32_t active_dec_sessions; /* Atomic active decoder count for adaptive headroom */

    void    *dl_common;
    void    *dl_dec;
    void    *dl_enc;
    void    *dl_sdk;

    dijun_vpu_oss_ctx_t *oss_ctx;
};

struct dijun_vpu_hw_session {
    struct dijun_vpu_hw_ctx *ctx;

    /* Level 2 per-session frame lock & Level 3c leaf buffer/IOVA lock */
    pthread_mutex_t op_mu;
    pthread_mutex_t buf_mu;

    uint32_t session_id;
    uint32_t codec_type;
    uint32_t is_encoder;
    uint32_t width;
    uint32_t height;
    uint32_t stride_bytes;
    uint32_t stride_pixels;
    uint32_t slice_height;
    uint32_t color_format;
    uint32_t bit_depth;
    uint32_t fps;
    uint32_t bitrate;
    uint32_t target_req_fps;     /* Unthrottled caller target fps (restored after thermal cooldown) */
    uint32_t target_req_bitrate; /* Unthrottled caller target bps (restored after thermal cooldown) */
    uint32_t gop;
    uint32_t create_flags;
    uint32_t frame_index;
    pthread_t bound_tid;
    int       bound_tid_set;

    /* Per-session isolated /dev/xring_vpu_memmap fd (serialized under buf_mu) */
    int      memmap_fd;

    int      enc_engine;
    int      dec_engine;

    dijun_vpu_oss_enc_session_t *oss_enc;
    dijun_vpu_oss_dec_session_t *oss_dec;
    uint32_t                     oss_drc_switches;

    struct dijun_h264_sw_ctx    sw_h264;
    struct dijun_vpu_sw_dec_ctx sw_dec;

    uint8_t  hdr_cache[8192];
    size_t   hdr_cache_len;
    int      hdr_sent_to_hw;
    uint8_t  nal_len_size;         /* R3.3-0B: 0=Annex-B, 1/2/4=AVCC/HVCC length prefix bytes */
    uint8_t  unexpected_dret_logs; /* R3.3-0D: cap first 2 unexpected dret hex16 snapshots */
    uint32_t ext_buf_miss_count;   /* R3.3-G4: EXT_BUF_MISS counter for 1/4/16/64n diag */
    uint64_t dec_pics_emitted;     /* R3.4-P0-3: Monotonic PIC_RDY frames emitted */
    uint64_t ext_bufs_returned;    /* R3.4-P0-3: Monotonic RETURN_OUT_BUF returned to decoder */

    /* VC8000E hardware encoder state */
    void    *hw_ewl_inst;
    int      hw_ewl_owned;
    void    *hw_vc_inst;
    int      hw_strm_started;
    uint32_t hw_pic_cnt; /* Monotonic VC8000E picture_cnt across enc_flush() */
    uint32_t hw_frames_since_idr;
    int      hw_force_next_idr;
    uint32_t hw_preproc_fmt;
    uint32_t hw_preproc_orig_w;
    uint32_t hw_preproc_orig_h;
    int      hw_vbr_enabled;
    uint32_t hw_hdr_mode;
    uint8_t  hw_vui_present;
    uint8_t  hw_vui_primaries;
    uint8_t  hw_vui_transfer;
    uint8_t  hw_vui_matrix;
    uint8_t  hw_vui_full_range;
    uint8_t  hw_hdr_vivid;
    uint8_t  hw_dyn_hdr_profile; /* 0=off, 81=Profile 8.1 (PQ), 84=Profile 8.4 (HLG) */
    uint8_t  hw_dyn_hdr_has_pending_rpu;
    uint32_t hw_dyn_hdr_pending_rpu_len;
    uint8_t  hw_dyn_hdr_pending_rpu[DIJUN_VPU_MAX_RPU_BYTES];
    uint8_t  hw_stream_hdr[512];
    uint32_t hw_stream_hdr_len;
    uint8_t *hw_gop_pic_cfg;                  /* 4608 B (0x1200) */
    uint8_t *hw_gop_special_cfg;              /* 1792 B (0x0700) */
    uint8_t *hw_gop_cfg_offset;               /* 64 B */
    uint8_t *hw_enc_in_buf;                   /* DIJUN_VCENC_IN_ALLOC_BYTES (reused per frame) */
    uint8_t *hw_enc_out_buf;                  /* DIJUN_VCENC_OUT_ALLOC_BYTES (reused per frame) */
    uint8_t  hw_gop_cfg_blob[DIJUN_VCENC_GOP_BLOB_BYTES]; /* Embedded into VCEncIn + 0x98 */
    struct dijun_ewl_linear_mem hw_bs_mem;
    struct dijun_ewl_linear_mem hw_yuv_mem;
    uint64_t enc_iova_seq;
    struct dijun_enc_iova_cache_slot enc_iova_cache[DIJUN_VPU_ENC_IOVA_CACHE_CAP];
    uint64_t fd_mmap_seq;
    struct dijun_fd_mmap_cache_slot fd_mmap_cache[DIJUN_VPU_FD_MMAP_CACHE_CAP];
    struct dijun_rgb_csc_pool *rgb_csc_pool;  /* Lazy per-session RGB32->NV12 work-stealing pool */
    uint32_t rgb_csc_frames;
    uint32_t rgb_csc_threads_last;
    uint64_t rgb_csc_sync_ns;
    uint64_t rgb_csc_conv_ns;
    uint64_t rgb_csc_enc_ns;

    /* VC8000D hardware decoder state */
    void    *hw_dwl_inst;
    void    *hw_dec_inst;
    uint8_t *hw_dec_cfg;
    uint8_t *hw_dec_in_buf;   /* 1024 B (reused per frame) */
    uint8_t *hw_dec_out_buf;  /* 256 B (reused per frame) */
    uint8_t *hw_dec_pic_buf;  /* 0x3b00 B (reused per frame) */
    uint8_t *hw_dec_seq_buf;  /* 0x500 B (reused per frame) */
    uint8_t *hw_dec_buf_info; /* DIJUN_VCDEC_BUF_INFO_BYTES (reused per frame) */
    uint32_t hw_dec_client_type;
    uint32_t hw_dec_vc_codec;
    uint32_t hw_dec_pic_id;
    uint32_t hw_dec_seq_w;
    uint32_t hw_dec_seq_h;
    uint32_t hw_dec_vis_w;
    uint32_t hw_dec_vis_h;
    uint32_t hw_dec_crop_x;
    uint32_t hw_dec_crop_y;
    uint32_t hw_dec_crop_w;
    uint32_t hw_dec_crop_h;
    uint8_t  hw_dec_interlaced;
    uint8_t  hw_dec_ppu_crop_active;
    uint8_t  hw_dec_res_chg_crop_stale;
    uint32_t hw_dec_ppu_crop_x;
    uint32_t hw_dec_ppu_crop_y;
    uint32_t hw_dec_ppu_crop_w;
    uint32_t hw_dec_ppu_crop_h;
    uint32_t hw_dec_min_bufs;
    uint64_t hw_dec_min_buf_sz;
    uint32_t dec_consec_strm_err;
    uint32_t hdr_reconfig_attempts;
    uint8_t  headroom_reconfig_done;
    uint8_t  client_bp_seen;
    uint8_t  ext_defer_feed; /* MOD04-R3: defer eager VCDecAddBuffer until stride recal + validation */
    int      hw_dec_info_set;
    int      hw_dec_hdrs_ready;
    int      hw_dec_eos_sent;
    uint32_t hw_dec_in_flight;
    int      has_eos_peek_pic;
    uint8_t  eos_peek_pic[DIJUN_VCDEC_PIC_PPU_SIZE];
    uint8_t  dec_vui_present;
    uint8_t  dec_vui_primaries;
    uint8_t  dec_vui_transfer;
    uint8_t  dec_vui_matrix;
    uint8_t  dec_vui_full_range;
    uint8_t  dec_hdr_type;
    uint8_t  dec_seen_dyn_hdr_rpu;
    uint32_t last_cuva_len;
    uint8_t  last_cuva_data[DIJUN_VPU_MAX_CUVA_BYTES];
    struct dijun_dwl_linear_mem hw_dec_strm_mem[2];
    uint32_t hw_dec_strm_slot;

    /* Internal DWL DPB fallback pool (when client does not use external zero-copy pool) */
    struct dijun_dwl_linear_mem hw_dec_dpb[DIJUN_VPU_HW_MAX_DPB_BUFS];
    uint32_t hw_dec_dpb_cnt;
    size_t   hw_dec_dpb_buf_sz;

    /* External OH_NativeBuffer DMA-BUF Zero-Copy Pool (34 slots) */
    int      ext_pool_mode;
    uint32_t active_pool_gen;
    uint32_t retiring_pool_gen;
    int      ext_iq_reset_done;
    int      pending_res_reconfig;
    uint32_t ext_stride_bytes;
    uint32_t ext_chroma_stride;
    uint32_t ext_slice_height;
    uint32_t ext_color_format;
    int      ext_afbc_active;
    int      ext_fallback_attempted;  /* W48-P2: at most 1 automatic ext_pool->internal fallback per session */
    int      ext_fallback_active;     /* W48-P2: session switched to internal DWL DPB + crop repack into pool slots */
    int32_t  ext_fallback_reason;     /* W48-P2: diagnostic reason code for fallback */
    struct dijun_ext_out_slot ext_out_pool[DIJUN_VPU_MAX_EXT_OUT_BUFS];

    /* Pending packet stashed across 4-step RESOLUTION_CHANGED reconfig */
    uint8_t *res_chg_pkt;
    size_t   res_chg_pkt_len;
    int64_t  res_chg_pkt_pts;
    int      res_chg_pkt_eos;
    uint32_t res_chg_pkt_flags;

    /* Lock-free display-order PTS & SpatialDap Vision NAL_UNSPEC62 RPU rings */
    struct dijun_vpu_pts_entry pts_ring[DIJUN_VPU_HW_RING_CAP];
    uint32_t pts_ring_next;
    uint64_t pts_ring_seq;
    int      has_emitted_pts;
    int64_t  last_emitted_pts;
    int64_t  last_pts_delta;
    struct dijun_vpu_rpu_entry rpu_ring[DIJUN_VPU_HW_RING_CAP];
    uint32_t rpu_ring_next;

    uint8_t  last_out_rpu[DIJUN_VPU_MAX_RPU_BYTES];
    uint32_t last_out_rpu_len;
    uint8_t  last_out_is_dyn_hdr_rpu;

    /* MOD04-DOUYIN: Low-overhead once-per-layout-change diagnostic fingerprint */
    uint8_t  dec_layout_logged;
    uint8_t  dec_stride_mismatch_logs;
    uint8_t  recal_deferred_logs;
    uint32_t dec_log_gen;
    uint32_t dec_log_pw;
    uint32_t dec_log_ph;
    uint32_t dec_log_ppu_sb;
    uint32_t dec_log_ppu_csb;
    uint32_t dec_log_slot_sb;
    uint32_t dec_log_out_sh;
    uint32_t dec_log_vis_w;
    uint32_t dec_log_vis_h;
    uint32_t dec_log_afbc;
    uint8_t  dec_count_tracked;
};

/* ---- Public Layer A Exports (SPEC §1.2) ---- */

int  dijun_vpu_hw_ctx_init(struct dijun_vpu_hw_ctx *ctx,
                           const struct dijun_vpu_sys_ops *sys_ops,
                           const struct dijun_vpu_hw_ops *hw_ops,
                           dijun_vpu_log_fn log_fn,
                           int in_process_preflight);
void dijun_vpu_hw_ctx_destroy(struct dijun_vpu_hw_ctx *ctx);

int  dijun_vpu_hw_thread_attach(struct dijun_vpu_hw_ctx *ctx);
void dijun_vpu_hw_thread_detach(struct dijun_vpu_hw_ctx *ctx);

int  dijun_vpu_hw_probe(struct dijun_vpu_hw_ctx *ctx,
                        struct dijun_vpu_probe_resp_v2 *out);

int  dijun_vpu_hw_session_create(struct dijun_vpu_hw_ctx *ctx,
                                 const struct dijun_vpu_create_req_v2 *req,
                                 struct dijun_vpu_hw_session **out_sess,
                                 struct dijun_vpu_create_resp_v2 *resp);
void dijun_vpu_hw_session_destroy(struct dijun_vpu_hw_ctx *ctx,
                                  struct dijun_vpu_hw_session *sess);

int  dijun_vpu_hw_reg_out_buf(struct dijun_vpu_hw_session *sess,
                              const struct dijun_vpu_reg_buf_req *req,
                              int dmabuf_fd);
int  dijun_vpu_hw_return_out_buf(struct dijun_vpu_hw_session *sess,
                                 uint32_t pool_gen, uint32_t buf_id);
int  dijun_vpu_hw_unreg_out_pool(struct dijun_vpu_hw_session *sess,
                                 uint32_t pool_gen);

int  dijun_vpu_hw_process_frame(struct dijun_vpu_hw_session *sess,
                                const struct dijun_vpu_process_req_v2 *req,
                                int in_fd, int out_fd,
                                struct dijun_vpu_process_resp_v2 *resp);
int  dijun_vpu_hw_flush(struct dijun_vpu_hw_session *sess, uint32_t port_mask);
int  dijun_vpu_hw_drain_eos(struct dijun_vpu_hw_session *sess,
                            struct dijun_vpu_process_resp_v2 *resp);
int  dijun_vpu_hw_drain_eos_fd(struct dijun_vpu_hw_session *sess,
                               const struct dijun_vpu_process_req_v2 *req,
                               int out_fd,
                               struct dijun_vpu_process_resp_v2 *resp);

uint32_t dijun_vpu_hw_copy_last_rpu(struct dijun_vpu_hw_session *sess,
                                    uint8_t *dst, uint32_t cap);

/* ---- Cross-TU Helpers inside libdijun_vpu_hw_core ---- */

void dijun_vpu_hw_logf(struct dijun_vpu_hw_ctx *ctx, const char *fmt, ...);

/* dijun_vpu_hw_mem.c */
int  dijun_vpu_hw_mem_open_session(struct dijun_vpu_hw_session *sess);
void dijun_vpu_hw_mem_close_session(struct dijun_vpu_hw_session *sess);
int  dijun_vpu_hw_mem_map_iova(struct dijun_vpu_hw_session *sess, int dmabuf_fd,
                               int flag, size_t size, uint64_t *out_iova);
void dijun_vpu_hw_mem_unmap_iova(struct dijun_vpu_hw_session *sess, int dmabuf_fd,
                                 int flag, uint64_t iova);
int  dijun_vpu_hw_mem_map_enc_cached(struct dijun_vpu_hw_session *sess, int dmabuf_fd,
                                     int flag, size_t size, uint64_t *out_iova);
void dijun_vpu_hw_mem_flush_enc_cache(struct dijun_vpu_hw_session *sess);
int  dijun_vpu_hw_mem_map_fd_cached(struct dijun_vpu_hw_session *sess, int fd,
                                    size_t min_len, int prot,
                                    void **out_ptr, size_t *out_map_len);
void dijun_vpu_hw_mem_flush_fd_mmap_cache(struct dijun_vpu_hw_session *sess);
int  dijun_vpu_hw_mem_feed_registered_to_dec(struct dijun_vpu_hw_session *sess);
uint32_t dijun_vpu_hw_mem_count_in_hw_queue(struct dijun_vpu_hw_session *sess);
void dijun_vpu_hw_mem_clear_all_hw_queue(struct dijun_vpu_hw_session *sess);
int  dijun_vpu_hw_mem_mark_iova_popped(struct dijun_vpu_hw_session *sess, uint64_t bus_addr);
struct dijun_ext_out_slot *dijun_vpu_hw_mem_claim_decoded_slot(struct dijun_vpu_hw_session *sess,
                                                               uint64_t luma_ba);
void dijun_vpu_hw_mem_mark_gen_retiring(struct dijun_vpu_hw_session *sess, uint32_t old_gen);
uint32_t dijun_vpu_hw_mem_count_avail_dec_slots(struct dijun_vpu_hw_session *sess);
int  dijun_vpu_hw_mem_validate_ext_pool_for_hdrs(struct dijun_vpu_hw_session *sess,
                                                 uint64_t next_buf_size,
                                                 uint32_t req_buf_num,
                                                 uint32_t *out_valid_slots,
                                                 uint32_t *out_min_slot_size);
void dijun_vpu_hw_mem_detach_iova_for_fallback(struct dijun_vpu_hw_session *sess);
int  dijun_vpu_hw_mem_acquire_fallback_slot(struct dijun_vpu_hw_session *sess,
                                            int *out_dup_fd,
                                            uint32_t *out_pool_gen,
                                            uint32_t *out_buf_id,
                                            uint32_t *out_size,
                                            uint32_t *out_stride_bytes,
                                            uint32_t *out_color_format);
void dijun_vpu_hw_mem_release_fallback_slot_on_err(struct dijun_vpu_hw_session *sess,
                                                   uint32_t pool_gen,
                                                   uint32_t buf_id);

/* dijun_vpu_hw_rpu.c */
#define DIJUN_VPU_SCAN_FAST_VCL_EXIT 0x01u
int  dijun_vpu_has_annexb_start(const uint8_t *bs, size_t n);
void dijun_vpu_scan_bitstream_ex(uint32_t codec_type, const uint8_t *bs, size_t n,
                                 uint32_t scan_flags,
                                 struct dijun_vpu_bs_scan_info *out);
void dijun_vpu_scan_bitstream(uint32_t codec_type, const uint8_t *bs, size_t n,
                              struct dijun_vpu_bs_scan_info *out);
void dijun_vpu_pts_rpu_clear(struct dijun_vpu_hw_session *sess);
void dijun_vpu_pts_ring_put(struct dijun_vpu_hw_session *sess, uint32_t pic_id, int64_t pts);
void dijun_vpu_pts_ring_put_ex(struct dijun_vpu_hw_session *sess, uint32_t pic_id, int64_t pts, int is_idr);
int64_t dijun_vpu_pts_ring_take(struct dijun_vpu_hw_session *sess, uint32_t pic_id, int64_t fallback_pts);
int64_t dijun_vpu_pts_ring_take_ex(struct dijun_vpu_hw_session *sess, uint32_t pic_id, int64_t fallback_pts, int *out_is_idr);
void dijun_vpu_rpu_ring_put(struct dijun_vpu_hw_session *sess, uint32_t pic_id, int64_t pts,
                            const uint8_t *rpu, uint32_t rpu_len);
uint32_t dijun_vpu_rpu_ring_take(struct dijun_vpu_hw_session *sess, uint32_t pic_id,
                                 uint8_t *dst, uint32_t cap);
uint32_t dijun_vpu_rpu_crc32_mpeg2(const uint8_t *data, size_t len);
int  dijun_vpu_dyn_hdr_validate_enc_cfg(uint32_t codec_type, uint32_t color_fmt,
                                     uint32_t bit_depth, uint32_t width, uint32_t height,
                                     uint8_t dyn_hdr_profile,
                                     uint8_t primaries, uint8_t transfer,
                                     uint8_t matrix, uint8_t full_range);
int  dijun_vpu_rpu_validate_and_parse(const uint8_t *in_buf, size_t in_len,
                                      int verify_crc,
                                      struct dijun_vpu_dyn_hdr_rpu_info *out_info);
int  dijun_vpu_rpu_encapsulate_nal62(const uint8_t *in_buf, size_t in_len,
                                     uint8_t expected_profile, int verify_crc,
                                     uint8_t *out_nal, size_t out_cap,
                                     size_t *out_len);
int  dijun_vpu_rpu_build_profile8_passthrough_nal(uint8_t profile,
                                                  uint8_t *out_nal, size_t out_cap,
                                                  size_t *out_len);
int  dijun_vpu_rpu_inject_into_hevc_au(uint8_t *au_buf, size_t au_len, size_t au_cap,
                                       const uint8_t *rpu_nal62, size_t rpu_len,
                                       size_t *out_new_len);

/* dijun_vpu_hw_enc.c */
int  dijun_vpu_enc_validate_spec_and_budget(uint32_t width, uint32_t height,
                                            uint32_t fps, uint32_t bitrate_bps,
                                            uint32_t color_fmt, uint32_t stride_bytes,
                                            uint32_t slice_height,
                                            uint64_t *out_frame_bytes);
int  dijun_vpu_hw_thermal_set_path(struct dijun_vpu_hw_ctx *ctx, const char *path);
int  dijun_vpu_hw_thermal_set_snapshot(struct dijun_vpu_hw_ctx *ctx,
                                       const struct dijun_vpu_thermal_snapshot *snap);
void dijun_vpu_hw_thermal_clear_snapshot(struct dijun_vpu_hw_ctx *ctx);
int  dijun_vpu_hw_thermal_parse_text(const char *text, size_t len,
                                     struct dijun_vpu_thermal_snapshot *out);
enum dijun_vpu_thermal_action dijun_vpu_hw_thermal_eval(
    struct dijun_vpu_hw_ctx *ctx,
    uint32_t width, uint32_t height,
    uint32_t req_fps, uint32_t req_bitrate_bps,
    uint32_t *out_eff_fps, uint32_t *out_eff_bitrate_bps);
int  dijun_vpu_hw_thermal_query(struct dijun_vpu_hw_ctx *ctx,
                                struct dijun_vpu_hw_session *sess,
                                struct dijun_vpu_thermal_state_resp *out);
int  dijun_vpu_hw_enc_set_dyn_hdr_rpu(struct dijun_vpu_hw_session *sess,
                                   uint8_t profile,
                                   const uint8_t *rpu_buf, size_t rpu_len,
                                   int verify_crc);
int  dijun_vpu_hw_enc_smoke_once_diag(const struct dijun_vpu_hw_ops *hw, dijun_vpu_log_fn log_fn);
int  dijun_vpu_hw_enc_smoke_once(const struct dijun_vpu_hw_ops *hw);
int  dijun_vpu_hw_enc_init_session(struct dijun_vpu_hw_ctx *ctx, struct dijun_vpu_hw_session *sess);
void dijun_vpu_hw_enc_release_session(struct dijun_vpu_hw_ctx *ctx, struct dijun_vpu_hw_session *sess);
int  dijun_vpu_hw_enc_process_frame(struct dijun_vpu_hw_session *sess,
                                    const struct dijun_vpu_process_req_v2 *req,
                                    int in_fd, int out_fd,
                                    struct dijun_vpu_process_resp_v2 *resp);
void dijun_vpu_hw_enc_flush(struct dijun_vpu_hw_session *sess);
int  dijun_vpu_hw_enc_drain_eos(struct dijun_vpu_hw_session *sess,
                                const struct dijun_vpu_process_req_v2 *req,
                                int out_fd,
                                struct dijun_vpu_process_resp_v2 *resp);

/* dijun_vpu_hw_dec.c */
int  dijun_vpu_hw_dec_smoke_once_diag(const struct dijun_vpu_hw_ops *hw, dijun_vpu_log_fn log_fn);
int  dijun_vpu_hw_dec_smoke_once(const struct dijun_vpu_hw_ops *hw);
int  dijun_vpu_hw_dec_init_session(struct dijun_vpu_hw_ctx *ctx, struct dijun_vpu_hw_session *sess);
void dijun_vpu_hw_dec_release_session(struct dijun_vpu_hw_ctx *ctx, struct dijun_vpu_hw_session *sess);
int  dijun_vpu_hw_dec_reset_iq_for_reconfig(struct dijun_vpu_hw_session *sess);
int  dijun_vpu_hw_dec_process_frame(struct dijun_vpu_hw_session *sess,
                                    const struct dijun_vpu_process_req_v2 *req,
                                    int in_fd, int out_fd,
                                    struct dijun_vpu_process_resp_v2 *resp);
void dijun_vpu_hw_dec_flush(struct dijun_vpu_hw_session *sess, uint32_t port_mask);
int  dijun_vpu_hw_dec_drain_eos(struct dijun_vpu_hw_session *sess,
                                const struct dijun_vpu_process_req_v2 *req,
                                int out_fd,
                                struct dijun_vpu_process_resp_v2 *resp);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_VPU_HW_CORE_H */
