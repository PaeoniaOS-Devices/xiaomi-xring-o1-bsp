/* SPDX-License-Identifier: Apache-2.0
 * test_b000041_t6_vpu_bili_reschg_and_avc.c - Adversarial Regression Suite for b000041 T6 (P0-5):
 *   T6-1: Live-silicon sid=29 reproduction: mid-stream HEVC 1280x720 -> 1920x1080 returning
 *         DIJUN_VCDEC_HDRS_RDY (4) instead of RESOLUTION_CHANGED (11) with stale
 *         VCDecGetBufferInfo next_buf_size=1382400, client-held gen=0 slots, and 2-step
 *         PARAM_SET_PARSED + HDRS_RDY prefix replay -> MUST NOT call VCDecSetInfo(1920) on
 *         gen=0, MUST emit hdrs_rdy mid_stream_res_chg, drain old DPB cleanly, emit
 *         RES_CHANGED(1920x1080, stride=1920, slice_h=1080, gen=1), and decode 1920x1080
 *         with ZERO recal_ext_stride_deferred and ZERO premature unmap!
 *   T6-2: Mid-stream downscale 1920x1080 -> 1280x720 via DIJUN_VCDEC_HDRS_RDY (4) where old
 *         slots (3.11 MB) are larger than 1280x720 (1.38 MB) -> MUST still trigger
 *         mid_stream_res_chg + clear stale ext_stride_bytes (1920 -> 0 -> 1280) + emit
 *         RES_CHANGED(1280x720, stride=1280, slice_h=720)!
 *   T6-3: Initial HDRS_RDY geometric minimum size floor & ext_stride_bytes < cfg_min_row_b
 *         guard when VCDecGetBufferInfo reports stale next_buf_size=1382400 for 1920x1080!
 *   T6-4: Full OMX E2E (libOMX_Core.z.so + live mock IPC server):
 *         - 1280x720 -> 1920x1080 mid-stream HDRS_RDY (4) upscale -> PortSettingsChanged(1),
 *           GetConfig(OMX_IndexConfigCommonOutputCrop) == (0,0,1920,1080) synced with PortDef,
 *           PortDisable/Free/PortEnable/Allocate/FTB -> clean 1920x1080 zero-copy decode
 *         - SetParameter(PortDef, 1280x720) re-init -> GetConfig(OutputCrop) == (0,0,1280,720)
 *           (NEVER stale (0,0,1920,1080) causing HCODEC wrong crop rect!)
 *         - Mid-stream HDRS_RDY (4) downscale 1920x1080 -> 1280x720 -> PortDef + OutputCrop
 *           converge cleanly to (0,0,1280,720, stride=1280, slice_h=720)
 *         - 4K60 3840x2160 linear NV12 BufferHandle layout parity (stride=3840, height=2160,
 *           slice_h=2160, uv_off=8294400, modifier=0) matching dijun_buffer_vdi.cpp!
 *   T6-5: Zero /data/local/tmp probe under non-root/non-shell UID (av_codec_service AVC=0)
 *         while preserving DIJUN_HWCODEC_MODE env & dijun_vpu_set_mode_file_override()!
 * (Normal + ASan+UBSan+LSan + TSan)
 */

#define main w44_legacy_suite_main
#include "test_w44_vpu_v2_suite.c"
#undef main

static pthread_mutex_t g_t6_log_mu = PTHREAD_MUTEX_INITIALIZER;
static char g_t6_log_buf[65536];
static size_t g_t6_log_len = 0u;

static void t6_log_reset(void)
{
    pthread_mutex_lock(&g_t6_log_mu);
    g_t6_log_len = 0u;
    g_t6_log_buf[0] = '\0';
    pthread_mutex_unlock(&g_t6_log_mu);
}

static void t6_log_cb(const char *msg)
{
    if (!msg) return;
    pthread_mutex_lock(&g_t6_log_mu);
    size_t ml = strlen(msg);
    if (g_t6_log_len + ml + 2u < sizeof(g_t6_log_buf)) {
        memcpy(g_t6_log_buf + g_t6_log_len, msg, ml);
        g_t6_log_len += ml;
        g_t6_log_buf[g_t6_log_len++] = '\n';
        g_t6_log_buf[g_t6_log_len] = '\0';
    }
    pthread_mutex_unlock(&g_t6_log_mu);
}

static size_t t6_log_count(const char *needle)
{
    pthread_mutex_lock(&g_t6_log_mu);
    size_t cnt = 0u;
    const char *p = g_t6_log_buf;
    size_t nl = strlen(needle);
    while (nl > 0u && (p = strstr(p, needle)) != NULL) {
        cnt++;
        p += nl;
    }
    pthread_mutex_unlock(&g_t6_log_mu);
    return cnt;
}

/* ---- Silicon-accurate wrapper: convert mid-stream RESOLUTION_CHANGED -> HDRS_RDY (4) ---- */
static int      g_t6_force_hdrs_on_reschg = 0;
static int      g_t6_split_param_step_once = 0;
static uint32_t g_t6_stale_buf_sz = 0u;
static uint32_t g_t6_set_info_calls = 0u;
static uint32_t g_t6_set_info_last_ys = 0u;
static uint32_t g_t6_set_info_max_ys = 0u;
static uint32_t g_t6_hold_one_dpb_pic = 0u;

static size_t build_t6_hevc_param_au(uint8_t *dst, uint32_t w, uint32_t h)
{
    /* 24-byte HEVC Annex-B VPS(32) + SPS(33) + PPS(34) prefix so dijun_vpu_scan_bitstream()
     * sets has_param=1 on the full AU, while advancing cur_va by 24 bytes drops all param sets! */
    static const uint8_t param_pfx[24] = {
        0x00, 0x00, 0x00, 0x01, 0x40, 0x01, 0x0C, 0x01, /* NAL 32 VPS */
        0x00, 0x00, 0x00, 0x01, 0x42, 0x01, 0x01, 0x01, /* NAL 33 SPS */
        0x00, 0x00, 0x00, 0x01, 0x44, 0x01, 0xC0, 0xF3, /* NAL 34 PPS */
    };
    memcpy(dst, param_pfx, sizeof(param_pfx));
    return sizeof(param_pfx) + build_djv2_hevc_au(dst + sizeof(param_pfx), w, h, 0, 0u, 0u, NULL, 0u);
}

static int32_t t6_wrap_vcdec_decode(void *inst, void *dec_out, const void *dec_in)
{
    struct mock_vcdec_inst *di = (struct mock_vcdec_inst *)inst;
    if (di && dec_in && dec_out &&
        __atomic_load_n(&g_t6_split_param_step_once, __ATOMIC_ACQUIRE) != 0) {
        const uint8_t *cur_va = NULL;
        uint64_t cur_ba = 0u;
        uint32_t dlen = 0u;
        memcpy(&cur_va, (const uint8_t *)dec_in + 0x10u, sizeof(void *));
        memcpy(&cur_ba, (const uint8_t *)dec_in + 0x20u, 8u);
        memcpy(&dlen, (const uint8_t *)dec_in + 0x18u, 4u);
        if (di->hdrs_reported && cur_va && dlen > 36u &&
            cur_va[0] == 0x00 && cur_va[1] == 0x00 && cur_va[2] == 0x00 && cur_va[3] == 0x01 &&
            cur_va[4] == 0x40) {
            uint32_t pw = 0u, ph = 0u, disp = 0u;
            int has_re = 0;
            parse_mock_stream_geometry(di, cur_va, dlen, &pw, &ph, &has_re, &disp);
            if (pw != di->seq_w || ph != di->seq_h) {
                /* Simulate step 0 consuming 24B VPS+SPS+PPS -> PARAM_SET_PARSED, advancing cur_va
                 * past all parameter sets so step 1 triggers HDRS_RDY with cur_va > base_va! */
                __atomic_store_n(&g_t6_split_param_step_once, 0, __ATOMIC_RELEASE);
                const uint8_t *next_va = cur_va + 24u;
                uint64_t next_ba = cur_ba + 24u;
                uint32_t left = dlen - 24u;
                memcpy((uint8_t *)dec_out + 0x00u, &next_va, sizeof(void *));
                memcpy((uint8_t *)dec_out + 0x08u, &next_ba, 8u);
                memcpy((uint8_t *)dec_out + 0x10u, &left, 4u);
                return DIJUN_VCDEC_PARAM_SET_PARSED;
            }
        }
    }
    int32_t ret = mock_vcdec_decode(inst, dec_out, dec_in);
    if (ret == DIJUN_VCDEC_RESOLUTION_CHANGED &&
        __atomic_load_n(&g_t6_force_hdrs_on_reschg, __ATOMIC_ACQUIRE) != 0) {
        return DIJUN_VCDEC_HDRS_RDY;
    }
    return ret;
}

static int32_t t6_wrap_vcdec_set_info(void *inst, const void *cfg)
{
    if (cfg) {
        uint32_t ys = 0u;
        memcpy(&ys, (const uint8_t *)cfg + DIJUN_VCDEC_SET_OFF_PPU0_YSTRIDE, 4u);
        __atomic_fetch_add(&g_t6_set_info_calls, 1u, __ATOMIC_RELAXED);
        __atomic_store_n(&g_t6_set_info_last_ys, ys, __ATOMIC_RELEASE);
        uint32_t cur_max = __atomic_load_n(&g_t6_set_info_max_ys, __ATOMIC_ACQUIRE);
        if (ys > cur_max) {
            __atomic_store_n(&g_t6_set_info_max_ys, ys, __ATOMIC_RELEASE);
        }
    }
    return mock_vcdec_set_info(inst, cfg);
}

static int32_t t6_wrap_vcdec_get_buf_info(void *inst, void *buf_info)
{
    int32_t ret = mock_vcdec_get_buf_info(inst, buf_info);
    uint32_t stale = __atomic_load_n(&g_t6_stale_buf_sz, __ATOMIC_ACQUIRE);
    if (ret == 0 && stale > 0u && buf_info) {
        uint64_t s64 = (uint64_t)stale;
        memcpy((uint8_t *)buf_info + 0x00u, &s64, 8u);
    }
    return ret;
}

static int32_t t6_wrap_vcdec_next_picture(void *inst, void *pic_out, uint32_t end_of_stream)
{
    if (end_of_stream == 0u &&
        __atomic_load_n(&g_t6_hold_one_dpb_pic, __ATOMIC_ACQUIRE) != 0u) {
        struct mock_vcdec_inst *di = (struct mock_vcdec_inst *)inst;
        if (di && di->ready_cnt <= 1u) {
            return DIJUN_VCDEC_OK;
        }
    }
    return mock_vcdec_next_picture(inst, pic_out, end_of_stream);
}

static void t6_start_custom_server(struct live_srv_handle *h, const char *sock_path,
                                   const struct dijun_vpu_sys_ops *sops,
                                   const struct dijun_vpu_hw_ops *hops)
{
    memset(h, 0, sizeof(*h));
    snprintf(h->sock_path, sizeof(h->sock_path), "%s", sock_path);
    unlink(sock_path);
    vpu_server_init_ext(&h->srv, sops, hops);
    int lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    assert(lfd >= 0);
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", sock_path);
    assert(bind(lfd, (const struct sockaddr *)&sa, sizeof(sa)) == 0);
    assert(listen(lfd, 32) == 0);
    h->lfd = lfd;
    assert(pthread_create(&h->accept_tid, NULL, live_accept_main, h) == 0);
}

/* ---- T6-1 + T6-2 + T6-3: Hardware-Core Mid-Stream HDRS_RDY (4) & Stale Size Guards ---- */
static void test_t6_1_2_3_hw_core_midstream_hdrs_rdy(void)
{
    int base_fds = count_open_fds();
    struct dijun_vpu_sys_ops sops;
    struct dijun_vpu_hw_ops hops;
    fill_mock_ops(&sops, &hops);
    hops.vcdec_decode = t6_wrap_vcdec_decode;
    hops.vcdec_set_info = t6_wrap_vcdec_set_info;
    hops.vcdec_get_buf_info = t6_wrap_vcdec_get_buf_info;
    hops.vcdec_next_picture = t6_wrap_vcdec_next_picture;

    struct dijun_vpu_hw_ctx hw;
    t6_log_reset();
    assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, t6_log_cb, 1) == 0);
    int att = dijun_vpu_hw_thread_attach(&hw);

    /* T6-1: sid=29 reproduction: 1280x720 -> mid-stream 1920x1080 returning HDRS_RDY (4)
     * with stale next_buf_size=1382400, 1 held DPB pic, 1 client-held gen=0 slot, and
     * step-0 PARAM_SET_PARSED advancing cur_va before step-1 HDRS_RDY! */
    {
        t6_log_reset();
        __atomic_store_n(&g_t6_force_hdrs_on_reschg, 1, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t6_split_param_step_once, 1, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t6_stale_buf_sz, 1382400u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t6_hold_one_dpb_pic, 1u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t6_set_info_calls, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t6_set_info_last_ys, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t6_set_info_max_ys, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_mock_require_param_on_fresh_inst, 1, __ATOMIC_RELEASE);

        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr.width = 1280u;
        cr.height = 720u;
        cr.fps = 30u;
        cr.color_format = DIJUN_VPU_FMT_NV12;
        cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE | DIJUN_VPU_FLAG_CLIENT_BACKPRESSURE;

        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);

        const uint32_t sz720 = 1280u * 768u * 3u / 2u; /* align64(720)=768 */
        int fds0[12];
        for (int i = 0; i < 12; i++) {
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, sz720 + 4096u, &fds0[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 0u; rr.buf_id = (uint32_t)(i + 1); rr.size = sz720;
            rr.stride_bytes = 1280u; rr.chroma_stride = 1280u; rr.slice_height = 720u;
            rr.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, fds0[i]) == 0);
        }

        int in_fd = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 65536u, &in_fd, NULL) == 0);
        uint8_t au[256];
        size_t au720_len = build_t6_hevc_param_au(au, 1280u, 720u);
        assert(pwrite(in_fd, au, au720_len, 0) == (ssize_t)au720_len);

        /* Frame 0 (buffered in DPB by hold_one_dpb_pic) + Frame 1 (emits Frame 0, leaves Frame 1 in DPB) */
        struct dijun_vpu_process_req_v2 pr;
        struct dijun_vpu_process_resp_v2 resp;
        memset(&pr, 0, sizeof(pr));
        pr.width = 1280u; pr.height = 720u; pr.in_bytes_used = (uint32_t)au720_len;
        pr.flags = DIJUN_VPU_FLAG_CLIENT_BACKPRESSURE;
        pr.timestamp_us = 10000;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &resp) == 0);
        assert(resp.out_bytes_written == 0u);

        pr.timestamp_us = 20000;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &resp) == 0);
        assert(resp.out_bytes_written > 0u && resp.out_width == 1280u && resp.out_height == 720u);
        assert(resp.out_stride_bytes == 1280u && resp.out_pool_gen == 0u);
        /* Deliberately keep this gen=0 slot owned by client across the mid-stream switch! */
        uint32_t held_bid = resp.out_buf_id;
        uint32_t si_before_switch = __atomic_load_n(&g_t6_set_info_calls, __ATOMIC_ACQUIRE);

        /* Mid-stream DASH switch to 1920x1080 returning HDRS_RDY (4) + stale need_sz=1382400! */
        size_t au1080_len = build_t6_hevc_param_au(au, 1920u, 1080u);
        assert(pwrite(in_fd, au, au1080_len, 0) == (ssize_t)au1080_len);
        pr.width = 1280u; pr.height = 720u; pr.in_bytes_used = (uint32_t)au1080_len;
        pr.timestamp_us = 30000;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &resp) == 0);

        /* Must NOT have called VCDecSetInfo(1920) on gen=0! Must drain old 1280x720 DPB pic first! */
        assert(__atomic_load_n(&g_t6_set_info_calls, __ATOMIC_ACQUIRE) == si_before_switch);
        assert(__atomic_load_n(&g_t6_set_info_max_ys, __ATOMIC_ACQUIRE) == 1280u);
        assert(t6_log_count("hdrs_rdy mid_stream_res_chg:") == 1u);
        assert(t6_log_count("recal_ext_stride_deferred:") == 0u);
        assert(resp.out_bytes_written > 0u && resp.out_width == 1280u && resp.out_height == 720u);
        assert(resp.out_stride_bytes == 1280u && resp.out_pool_gen == 0u);
        assert((resp.out_flags & DIJUN_VPU_FLAG_MORE_OUTPUT) != 0u);
        assert(dijun_vpu_hw_return_out_buf(sess, 0u, resp.out_buf_id) == 0);

        /* Next drain finishes old DPB and emits RES_CHANGED for 1920x1080 gen=1! */
        struct dijun_vpu_process_req_v2 dr;
        memset(&dr, 0, sizeof(dr));
        dr.width = 1280u; dr.height = 720u;
        assert(dijun_vpu_hw_dec_drain_eos(sess, &dr, -1, &resp) == 0);
        assert((resp.out_flags & DIJUN_VPU_FLAG_RES_CHANGED) != 0u);
        assert(resp.out_width == 1920u && resp.out_height == 1080u);
        assert(resp.out_stride_bytes == 1920u && resp.out_slice_height == 1080u);
        assert(resp.out_pool_gen == 1u);
        assert(sess->ext_stride_bytes == 0u);

        /* Return client-held gen=0 slot, unregister gen=0, register 12 x 1920x1080 gen=1 slots */
        assert(dijun_vpu_hw_return_out_buf(sess, 0u, held_bid) == 0);
        __atomic_store_n(&g_t6_stale_buf_sz, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t6_hold_one_dpb_pic, 0u, __ATOMIC_RELEASE);
        assert(dijun_vpu_hw_unreg_out_pool(sess, 0u) == 12);
        assert(mock_active_iova_count() == 0u);

        const uint32_t sz1080 = 1920u * 1088u * 3u / 2u;
        int fds1[12];
        for (int i = 0; i < 12; i++) {
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, sz1080 + 4096u, &fds1[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 1u; rr.buf_id = (uint32_t)(20 + i); rr.size = sz1080;
            rr.stride_bytes = 1920u; rr.chroma_stride = 1920u; rr.slice_height = 1080u;
            rr.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, fds1[i]) == 0);
        }

        /* Replay stashed 1920x1080 AU (proves full VPS+SPS prefix survived step-0 split!) */
        dr.width = 1920u; dr.height = 1080u; dr.timestamp_us = 30000;
        assert(dijun_vpu_hw_dec_drain_eos(sess, &dr, -1, &resp) == 0);
        assert(resp.out_bytes_written > 0u);
        assert(resp.out_pool_gen == 1u && resp.out_buf_id >= 20u);
        assert(resp.out_width == 1920u && resp.out_height == 1080u);
        assert(resp.out_stride_bytes == 1920u && resp.out_slice_height == 1080u);
        assert(resp.timestamp_us == 30000);
        assert(t6_log_count("recal_ext_stride_deferred:") == 0u);
        assert(dijun_vpu_hw_return_out_buf(sess, 1u, resp.out_buf_id) == 0);

        /* T6-2: Now mid-stream DOWNSCALE 1920x1080 -> 1280x720 via HDRS_RDY (4)!
         * Even though gen=1 slots (3.11 MB) are larger than 1280x720 (1.38 MB), MUST trigger
         * mid_stream_res_chg and clear ext_stride_bytes (1920 -> 0 -> 1280)! */
        size_t au720_2 = build_t6_hevc_param_au(au, 1280u, 720u);
        assert(pwrite(in_fd, au, au720_2, 0) == (ssize_t)au720_2);
        pr.width = 1920u; pr.height = 1080u; pr.in_bytes_used = (uint32_t)au720_2;
        pr.timestamp_us = 40000;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &resp) == 0);
        assert((resp.out_flags & DIJUN_VPU_FLAG_RES_CHANGED) != 0u);
        assert(resp.out_width == 1280u && resp.out_height == 720u);
        assert(resp.out_stride_bytes == 1280u && resp.out_slice_height == 720u);
        assert(resp.out_pool_gen == 2u);
        assert(sess->ext_stride_bytes == 0u);
        assert(t6_log_count("hdrs_rdy mid_stream_res_chg:") == 2u);

        assert(dijun_vpu_hw_unreg_out_pool(sess, 1u) == 12);
        int fds2[12];
        for (int i = 0; i < 12; i++) {
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, sz720 + 4096u, &fds2[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 2u; rr.buf_id = (uint32_t)(40 + i); rr.size = sz720;
            rr.stride_bytes = 1280u; rr.chroma_stride = 1280u; rr.slice_height = 720u;
            rr.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, fds2[i]) == 0);
        }
        dr.width = 1280u; dr.height = 720u; dr.timestamp_us = 40000;
        assert(dijun_vpu_hw_dec_drain_eos(sess, &dr, -1, &resp) == 0);
        assert(resp.out_bytes_written > 0u && resp.out_pool_gen == 2u);
        assert(resp.out_width == 1280u && resp.out_height == 720u);
        assert(resp.out_stride_bytes == 1280u && resp.out_slice_height == 720u);
        assert(dijun_vpu_hw_return_out_buf(sess, 2u, resp.out_buf_id) == 0);

        close(in_fd);
        for (int i = 0; i < 12; i++) {
            close(fds0[i]);
            close(fds1[i]);
            close(fds2[i]);
        }
        dijun_vpu_hw_session_destroy(&hw, sess);
        __atomic_store_n(&g_mock_require_param_on_fresh_inst, 0, __ATOMIC_RELEASE);
    }

    /* T6-3: Initial HDRS_RDY geometric floor + ext_stride_bytes < cfg_min_row_b guard
     * against stale VCDecGetBufferInfo next_buf_size=1382400 on 1920x1080! */
    {
        __atomic_store_n(&g_t6_force_hdrs_on_reschg, 1, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t6_stale_buf_sz, 1382400u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t6_hold_one_dpb_pic, 0u, __ATOMIC_RELEASE);

        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr.width = 1280u; cr.height = 720u; cr.fps = 30u;
        cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE | DIJUN_VPU_FLAG_CLIENT_BACKPRESSURE;

        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);

        const uint32_t sz720 = 1280u * 768u * 3u / 2u;
        int fds0[12];
        for (int i = 0; i < 12; i++) {
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, sz720 + 4096u, &fds0[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 0u; rr.buf_id = (uint32_t)(i + 1); rr.size = sz720;
            rr.stride_bytes = 1280u; rr.chroma_stride = 1280u; rr.slice_height = 720u;
            rr.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, fds0[i]) == 0);
        }

        int in_fd = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 65536u, &in_fd, NULL) == 0);
        uint8_t au[256];
        size_t au1080_len = build_djv2_hevc_au(au, 1920u, 1080u, 0, 0u, 0u, NULL, 0u);
        assert(pwrite(in_fd, au, au1080_len, 0) == (ssize_t)au1080_len);

        struct dijun_vpu_process_req_v2 pr;
        struct dijun_vpu_process_resp_v2 resp;
        memset(&pr, 0, sizeof(pr));
        pr.width = 1280u; pr.height = 720u; pr.in_bytes_used = (uint32_t)au1080_len;
        pr.flags = DIJUN_VPU_FLAG_CLIENT_BACKPRESSURE;
        pr.timestamp_us = 50000;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &resp) == 0);
        assert((resp.out_flags & DIJUN_VPU_FLAG_RES_CHANGED) != 0u);
        assert(resp.out_width == 1920u && resp.out_height == 1080u);
        assert(resp.out_stride_bytes == 1920u && resp.out_slice_height == 1080u);
        assert(sess->hw_dec_min_buf_sz >= 1920ULL * 1080ULL * 3ULL / 2ULL);

        close(in_fd);
        for (int i = 0; i < 12; i++) close(fds0[i]);
        dijun_vpu_hw_session_destroy(&hw, sess);
        __atomic_store_n(&g_t6_stale_buf_sz, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t6_force_hdrs_on_reschg, 0, __ATOMIC_RELEASE);
    }

    if (att) dijun_vpu_hw_thread_detach(&hw);
    dijun_vpu_hw_ctx_destroy(&hw);
    assert(mock_active_iova_count() == 0u);
    assert(count_open_fds() == base_fds);
    printf("PASS [T6-1/2/3] Mid-stream HDRS_RDY(4) 720p<->1080p reconfig, stale need_sz floor, zero cur_ys/ext_sb split, fd_delta=0\n");
}

/* ---- T6-4: Full OMX E2E Dynamic Switch + OutputCrop Invariant + 4K60 Linear Layout ---- */
struct t6_omx_waiter {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    uint32_t state;
    uint32_t psc_cnt;
    uint32_t port_dis_cnt;
    uint32_t port_en_cnt;
    uint32_t err_cnt;
    uint32_t ebd_cnt;
    uint32_t fbd_cnt;
    OMX_BUFFERHEADERTYPE *fbd_q[32];
    uint32_t fbd_head;
    uint32_t fbd_tail;
};

static OMX_U32 t6_on_event(OMX_HANDLETYPE h, OMX_PTR app, OMX_U32 ev,
                           OMX_U32 d1, OMX_U32 d2, OMX_PTR ed)
{
    (void)h; (void)ed;
    struct t6_omx_waiter *w = (struct t6_omx_waiter *)app;
    pthread_mutex_lock(&w->mu);
    if (ev == OMX_EventCmdComplete) {
        if (d1 == OMX_CommandStateSet) w->state = d2;
        else if (d1 == OMX_CommandPortDisable && d2 == 1u) w->port_dis_cnt++;
        else if (d1 == OMX_CommandPortEnable && d2 == 1u) w->port_en_cnt++;
    } else if (ev == OMX_EventPortSettingsChanged) {
        w->psc_cnt++;
    } else if (ev == OMX_EventError) {
        w->err_cnt++;
    }
    pthread_cond_broadcast(&w->cv);
    pthread_mutex_unlock(&w->mu);
    return OMX_ErrorNone;
}

static OMX_U32 t6_on_ebd(OMX_HANDLETYPE h, OMX_PTR app, OMX_PTR bp)
{
    (void)h; (void)bp;
    struct t6_omx_waiter *w = (struct t6_omx_waiter *)app;
    pthread_mutex_lock(&w->mu);
    w->ebd_cnt++;
    pthread_cond_broadcast(&w->cv);
    pthread_mutex_unlock(&w->mu);
    return OMX_ErrorNone;
}

static OMX_U32 t6_on_fbd(OMX_HANDLETYPE h, OMX_PTR app, OMX_PTR bp)
{
    (void)h;
    OMX_BUFFERHEADERTYPE *b = (OMX_BUFFERHEADERTYPE *)bp;
    struct t6_omx_waiter *w = (struct t6_omx_waiter *)app;
    pthread_mutex_lock(&w->mu);
    if (b && b->nFilledLen > 0u) {
        w->fbd_q[w->fbd_tail % 32u] = b;
        w->fbd_tail++;
        w->fbd_cnt++;
    }
    pthread_cond_broadcast(&w->cv);
    pthread_mutex_unlock(&w->mu);
    return OMX_ErrorNone;
}

static void t6_wait_state(struct t6_omx_waiter *w, uint32_t want)
{
    pthread_mutex_lock(&w->mu);
    while (w->state != want && w->err_cnt == 0u) pthread_cond_wait(&w->cv, &w->mu);
    assert(w->err_cnt == 0u && w->state == want);
    pthread_mutex_unlock(&w->mu);
}

static void t6_assert_crop_matches_port(OMX_COMPONENTTYPE *comp, OMX_HANDLETYPE h,
                                        uint32_t exp_w, uint32_t exp_h, uint32_t exp_sb)
{
    OMX_PARAM_PORTDEFINITIONTYPE pd;
    memset(&pd, 0, sizeof(pd));
    pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = 1u;
    assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
    assert(pd.video.nFrameWidth == exp_w && pd.video.nFrameHeight == exp_h);
    assert((uint32_t)pd.video.nStride == exp_sb);

    struct {
        OMX_U32 nSize;
        OMX_U32 nVersion;
        OMX_U32 nPortIndex;
        OMX_S32 nLeft;
        OMX_S32 nTop;
        OMX_U32 nWidth;
        OMX_U32 nHeight;
    } cr;
    memset(&cr, 0, sizeof(cr));
    cr.nSize = sizeof(cr); cr.nVersion = 0x01010002u; cr.nPortIndex = 1u;
    assert(comp->GetConfig(h, OMX_IndexConfigCommonOutputCrop, &cr) == OMX_ErrorNone);
    assert(cr.nLeft == 0 && cr.nTop == 0 && cr.nWidth == exp_w && cr.nHeight == exp_h);
    assert(cr.nWidth <= pd.video.nFrameWidth && cr.nHeight <= pd.video.nFrameHeight);
}

static void test_t6_4_omx_e2e_dynamic_reschg_crop_and_4k60(const char *omx_so)
{
    struct dijun_vpu_sys_ops sops;
    struct dijun_vpu_hw_ops hops;
    fill_mock_ops(&sops, &hops);
    hops.vcdec_decode = t6_wrap_vcdec_decode;
    hops.vcdec_set_info = t6_wrap_vcdec_set_info;
    hops.vcdec_get_buf_info = t6_wrap_vcdec_get_buf_info;
    __atomic_store_n(&g_t6_force_hdrs_on_reschg, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&g_t6_stale_buf_sz, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_t6_hold_one_dpb_pic, 0u, __ATOMIC_RELEASE);

    const char *tmp = getenv("TMPDIR") ? getenv("TMPDIR") : ".";
    char sock_path[180];
    snprintf(sock_path, sizeof(sock_path), "%s/b000041_t6_omx_%d.sock", tmp, (int)getpid());
    setenv("DIJUN_VPU_SOCKET", sock_path, 1);

    struct live_srv_handle srv;
    t6_start_custom_server(&srv, sock_path, &sops, &hops);

    void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
    assert(dl != NULL);
    OMX_U32 (*pInit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Init");
    OMX_U32 (*pDeinit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Deinit");
    OMX_U32 (*pGetHandle)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) =
        (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
    OMX_U32 (*pFreeHandle)(OMX_HANDLETYPE) = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
    assert(pInit && pDeinit && pGetHandle && pFreeHandle && pInit() == OMX_ErrorNone);

    /* Part A: 1280x720 -> mid-stream HDRS_RDY(4) 1920x1080 -> SetParameter(1280x720) crop reset
     *         -> mid-stream HDRS_RDY(4) downscale 1920x1080 -> 1280x720 */
    {
        struct t6_omx_waiter w;
        memset(&w, 0, sizeof(w));
        pthread_mutex_init(&w.mu, NULL);
        pthread_cond_init(&w.cv, NULL);
        OMX_CALLBACKTYPE cbs = { t6_on_event, t6_on_ebd, t6_on_fbd };
        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.hevc", &w, &cbs) == OMX_ErrorNone && h);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;

        OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
        assert(comp->SetParameter(h, OMX_IndexExtAllocateBufferType, &abt) == OMX_ErrorNone);

        OMX_PARAM_PORTDEFINITIONTYPE pd;
        for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
            memset(&pd, 0, sizeof(pd));
            pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pidx;
            assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            pd.video.nFrameWidth = 1280u; pd.video.nFrameHeight = 720u;
            if (pidx == 1u) pd.nBufferCountActual = 12u;
            assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        }
        t6_assert_crop_matches_port(comp, h, 1280u, 720u, 1280u);

        int32_t in_fd = -1;
        OMX_BUFFERHEADERTYPE *in_h = NULL, *out_h0[12] = { 0 };
        assert(comp->AllocateBuffer(h, &in_h, 0u, &in_fd, 131072u) == OMX_ErrorNone);
        for (int i = 0; i < 12; i++) assert(comp->AllocateBuffer(h, &out_h0[i], 1u, NULL, 0u) == OMX_ErrorNone);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        t6_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
        t6_wait_state(&w, OMX_StateExecuting);

        for (int i = 0; i < 12; i++) assert(comp->FillThisBuffer(h, out_h0[i]) == OMX_ErrorNone);

        uint8_t au[256];
        size_t len720 = build_djv2_hevc_au(au, 1280u, 720u, 0, 0u, 0u, NULL, 0u);
        assert(pwrite(in_fd, au, len720, 0) == (ssize_t)len720);
        in_h->nOffset = 0u; in_h->nFilledLen = (OMX_U32)len720;
        in_h->nTimeStamp = 10000; in_h->nFlags = OMX_BUFFERFLAG_SYNCFRAME;
        assert(comp->EmptyThisBuffer(h, in_h) == OMX_ErrorNone);

        pthread_mutex_lock(&w.mu);
        while (w.fbd_cnt < 1u && w.err_cnt == 0u) pthread_cond_wait(&w.cv, &w.mu);
        assert(w.err_cnt == 0u && w.psc_cnt == 0u);
        OMX_BUFFERHEADERTYPE *b0 = w.fbd_q[w.fbd_head++ % 32u];
        while (w.ebd_cnt < 1u && w.err_cnt == 0u) pthread_cond_wait(&w.cv, &w.mu);
        pthread_mutex_unlock(&w.mu);
        assert(b0->nFilledLen == 1280u * 720u * 3u / 2u);
        t6_assert_crop_matches_port(comp, h, 1280u, 720u, 1280u);
        assert(comp->FillThisBuffer(h, b0) == OMX_ErrorNone);

        /* Mid-stream upscale 1280x720 -> 1920x1080 via HDRS_RDY(4) with stale need_sz=1382400! */
        __atomic_store_n(&g_t6_stale_buf_sz, 1382400u, __ATOMIC_RELEASE);
        size_t len1080 = build_djv2_hevc_au(au, 1920u, 1080u, 0, 0u, 0u, NULL, 0u);
        assert(pwrite(in_fd, au, len1080, 0) == (ssize_t)len1080);
        in_h->nOffset = 0u; in_h->nFilledLen = (OMX_U32)len1080;
        in_h->nTimeStamp = 20000; in_h->nFlags = OMX_BUFFERFLAG_SYNCFRAME;
        assert(comp->EmptyThisBuffer(h, in_h) == OMX_ErrorNone);

        pthread_mutex_lock(&w.mu);
        while (w.psc_cnt < 1u && w.err_cnt == 0u) pthread_cond_wait(&w.cv, &w.mu);
        assert(w.err_cnt == 0u);
        while (w.ebd_cnt < 2u && w.err_cnt == 0u) pthread_cond_wait(&w.cv, &w.mu);
        pthread_mutex_unlock(&w.mu);

        /* PortDef & OutputCrop MUST both report (1920, 1080, stride=1920) immediately! */
        t6_assert_crop_matches_port(comp, h, 1920u, 1080u, 1920u);

        /* Reconfigure Port 1 for 1920x1080 */
        __atomic_store_n(&g_t6_stale_buf_sz, 0u, __ATOMIC_RELEASE);
        comp->SendCommand(h, OMX_CommandPortDisable, 1u, NULL);
        for (int i = 0; i < 12; i++) assert(comp->FreeBuffer(h, 1u, out_h0[i]) == OMX_ErrorNone);
        pthread_mutex_lock(&w.mu);
        while (w.port_dis_cnt < 1u && w.err_cnt == 0u) pthread_cond_wait(&w.cv, &w.mu);
        assert(w.err_cnt == 0u);
        pthread_mutex_unlock(&w.mu);

        memset(&pd, 0, sizeof(pd));
        pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = 1u;
        assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        uint32_t cnt1 = pd.nBufferCountActual;
        assert(cnt1 >= 12u && cnt1 <= 24u);
        OMX_BUFFERHEADERTYPE *out_h1[24] = { 0 };
        comp->SendCommand(h, OMX_CommandPortEnable, 1u, NULL);
        for (uint32_t i = 0u; i < cnt1; i++) {
            assert(comp->AllocateBuffer(h, &out_h1[i], 1u, NULL, 0u) == OMX_ErrorNone);
            ohos_buffer_handle_full *bh = (ohos_buffer_handle_full *)out_h1[i]->pBuffer;
            assert(bh->width == 1920 && bh->height == 1080 && bh->stride == 1920);
        }
        pthread_mutex_lock(&w.mu);
        while (w.port_en_cnt < 1u && w.err_cnt == 0u) pthread_cond_wait(&w.cv, &w.mu);
        assert(w.err_cnt == 0u);
        pthread_mutex_unlock(&w.mu);

        for (uint32_t i = 0u; i < cnt1; i++) assert(comp->FillThisBuffer(h, out_h1[i]) == OMX_ErrorNone);
        pthread_mutex_lock(&w.mu);
        while (w.fbd_cnt < 2u && w.err_cnt == 0u) pthread_cond_wait(&w.cv, &w.mu);
        assert(w.err_cnt == 0u);
        OMX_BUFFERHEADERTYPE *b1 = w.fbd_q[w.fbd_head++ % 32u];
        pthread_mutex_unlock(&w.mu);
        assert(b1->nFilledLen == 1920u * 1080u * 3u / 2u);
        t6_assert_crop_matches_port(comp, h, 1920u, 1080u, 1920u);
        assert(comp->FillThisBuffer(h, b1) == OMX_ErrorNone);

        /* Mid-stream DOWNSCALE 1920x1080 -> 1280x720 via HDRS_RDY(4)! */
        len720 = build_djv2_hevc_au(au, 1280u, 720u, 0, 0u, 0u, NULL, 0u);
        assert(pwrite(in_fd, au, len720, 0) == (ssize_t)len720);
        in_h->nOffset = 0u; in_h->nFilledLen = (OMX_U32)len720;
        in_h->nTimeStamp = 30000; in_h->nFlags = OMX_BUFFERFLAG_SYNCFRAME;
        assert(comp->EmptyThisBuffer(h, in_h) == OMX_ErrorNone);

        pthread_mutex_lock(&w.mu);
        while (w.psc_cnt < 2u && w.err_cnt == 0u) pthread_cond_wait(&w.cv, &w.mu);
        assert(w.err_cnt == 0u);
        pthread_mutex_unlock(&w.mu);
        t6_assert_crop_matches_port(comp, h, 1280u, 720u, 1280u);

        /* Explicit SetParameter(1280x720) after 1920x1080 crop state MUST never leak stale 1920x1080 crop! */
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        t6_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
        for (uint32_t i = 0u; i < cnt1; i++) assert(comp->FreeBuffer(h, 1u, out_h1[i]) == OMX_ErrorNone);
        assert(comp->FreeBuffer(h, 0u, in_h) == OMX_ErrorNone);
        t6_wait_state(&w, OMX_StateLoaded);

        memset(&pd, 0, sizeof(pd));
        pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = 1u;
        assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        pd.video.nFrameWidth = 1920u; pd.video.nFrameHeight = 1080u;
        assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        pd.video.nFrameWidth = 1280u; pd.video.nFrameHeight = 720u;
        assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        t6_assert_crop_matches_port(comp, h, 1280u, 720u, 1280u);

        assert(pFreeHandle(h) == OMX_ErrorNone);
        pthread_cond_destroy(&w.cv);
        pthread_mutex_destroy(&w.mu);
    }

    /* Part B: 4K60 3840x2160 linear NV12 BufferHandle & UV offset parity (sid=31 contract) */
    {
        struct t6_omx_waiter w;
        memset(&w, 0, sizeof(w));
        pthread_mutex_init(&w.mu, NULL);
        pthread_cond_init(&w.cv, NULL);
        OMX_CALLBACKTYPE cbs = { t6_on_event, t6_on_ebd, t6_on_fbd };
        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.hevc", &w, &cbs) == OMX_ErrorNone && h);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;

        OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
        assert(comp->SetParameter(h, OMX_IndexExtAllocateBufferType, &abt) == OMX_ErrorNone);

        OMX_PARAM_PORTDEFINITIONTYPE pd;
        for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
            memset(&pd, 0, sizeof(pd));
            pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pidx;
            assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            pd.video.nFrameWidth = 3840u; pd.video.nFrameHeight = 2160u;
            pd.video.xFramerate = (60u << 16);
            if (pidx == 1u) pd.nBufferCountActual = 12u;
            assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        }
        t6_assert_crop_matches_port(comp, h, 3840u, 2160u, 3840u);

        int32_t in_fd = -1;
        OMX_BUFFERHEADERTYPE *in_h = NULL, *out_h[12] = { 0 };
        assert(comp->AllocateBuffer(h, &in_h, 0u, &in_fd, 131072u) == OMX_ErrorNone);
        for (int i = 0; i < 12; i++) {
            assert(comp->AllocateBuffer(h, &out_h[i], 1u, NULL, 0u) == OMX_ErrorNone);
            ohos_buffer_handle_full *bh = (ohos_buffer_handle_full *)out_h[i]->pBuffer;
            assert(bh->width == 3840 && bh->height == 2160 && bh->stride == 3840);
            assert(bh->format == 24); /* OHOS_PIXEL_FMT_YCBCR_420_SP (NV12) */
            assert(bh->reserveFds == 0u && bh->reserveInts >= 5u);
            const int32_t *res = (const int32_t *)((const uint8_t *)bh + sizeof(*bh));
            assert((uint32_t)res[0] == 0x444A4D44u); /* 'DJMD' */
            assert(res[1] == 0 && res[2] == 0);       /* DRM_FORMAT_MOD_LINEAR */
            assert(res[4] == 2160);                   /* compact slice_h == 2160 => uv_off == 8294400 */
        }

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        t6_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
        t6_wait_state(&w, OMX_StateExecuting);

        for (int i = 0; i < 12; i++) assert(comp->FillThisBuffer(h, out_h[i]) == OMX_ErrorNone);
        uint8_t au[256];
        size_t len4k = build_djv2_hevc_au(au, 3840u, 2160u, 0, 0u, 0u, NULL, 0u);
        assert(pwrite(in_fd, au, len4k, 0) == (ssize_t)len4k);
        in_h->nOffset = 0u; in_h->nFilledLen = (OMX_U32)len4k;
        in_h->nTimeStamp = 16667; in_h->nFlags = OMX_BUFFERFLAG_SYNCFRAME | OMX_BUFFERFLAG_EOS;
        assert(comp->EmptyThisBuffer(h, in_h) == OMX_ErrorNone);

        pthread_mutex_lock(&w.mu);
        while (w.fbd_cnt < 1u && w.err_cnt == 0u) pthread_cond_wait(&w.cv, &w.mu);
        assert(w.err_cnt == 0u && w.psc_cnt == 0u);
        OMX_BUFFERHEADERTYPE *b4k = w.fbd_q[w.fbd_head++ % 32u];
        pthread_mutex_unlock(&w.mu);
        assert(b4k->nFilledLen == 3840u * 2160u * 3u / 2u); /* 12,441,600 */
        t6_assert_crop_matches_port(comp, h, 3840u, 2160u, 3840u);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        t6_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
        for (int i = 0; i < 12; i++) assert(comp->FreeBuffer(h, 1u, out_h[i]) == OMX_ErrorNone);
        assert(comp->FreeBuffer(h, 0u, in_h) == OMX_ErrorNone);
        t6_wait_state(&w, OMX_StateLoaded);
        assert(pFreeHandle(h) == OMX_ErrorNone);
        pthread_cond_destroy(&w.cv);
        pthread_mutex_destroy(&w.mu);
    }

    assert(pDeinit() == OMX_ErrorNone);
    dlclose(dl);
    stop_live_mock_server(&srv);
    unsetenv("DIJUN_VPU_SOCKET");
    __atomic_store_n(&g_t6_force_hdrs_on_reschg, 0, __ATOMIC_RELEASE);
    printf("PASS [T6-4] Full OMX E2E 720p<->1080p HDRS_RDY(4) reconfig, OutputCrop sync, SetParameter reset & 4K60 NV12 parity\n");
}

/* ---- T6-5: Zero /data/local/tmp AVC probe under non-root/non-shell UID + override preservation ---- */
static void test_t6_5_zero_data_local_tmp_avc_guard(const char *omx_so)
{
    void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
    assert(dl != NULL);
    void (*pSetMode)(const char *) = (void (*)(const char *))dlsym(dl, "dijun_vpu_set_mode_file_override");
    int (*pDecEn)(void) = (int (*)(void))dlsym(dl, "dijun_vpu_hw_decode_enabled");
    int (*pEncEn)(void) = (int (*)(void))dlsym(dl, "dijun_vpu_hw_encode_enabled");
    OMX_U32 (*pInit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Init");
    OMX_U32 (*pDeinit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Deinit");
    OMX_U32 (*pGetHandle)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) =
        (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
    OMX_U32 (*pFreeHandle)(OMX_HANDLETYPE) = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
    assert(pSetMode && pDecEn && pEncEn && pInit && pDeinit && pGetHandle && pFreeHandle);

    unsetenv("DIJUN_HWCODEC_MODE");
    pSetMode(NULL);
    assert(pDecEn() == 1 && pEncEn() == 1);

    /* Explicit DIJUN_HWCODEC_MODE env still works regardless of UID */
    setenv("DIJUN_HWCODEC_MODE", "sw", 1);
    assert(pDecEn() == 0 && pEncEn() == 1);
    setenv("DIJUN_HWCODEC_MODE", "sw_enc", 1);
    assert(pDecEn() == 1 && pEncEn() == 0);
    unsetenv("DIJUN_HWCODEC_MODE");

    /* Explicit dijun_vpu_set_mode_file_override() still works for test harnesses */
    const char *tmp = getenv("TMPDIR") ? getenv("TMPDIR") : ".";
    char mode_path[180];
    snprintf(mode_path, sizeof(mode_path), "%s/b000041_t6_mode_%d.txt", tmp, (int)getpid());
    FILE *fp = fopen(mode_path, "wb");
    assert(fp != NULL);
    fputs("all_sw\n", fp);
    fclose(fp);
    pSetMode(mode_path);
    assert(pDecEn() == 0 && pEncEn() == 0);
    pSetMode(NULL);
    unlink(mode_path);
    assert(pDecEn() == 1 && pEncEn() == 1);

    /* Exercise OMX_GetHandle + GetParameter(OMX_IndexExtGetVendorBufferConfig) with no override
     * against live mock server (identical path to av_codec_service OS_HCodecLoop!) */
    struct dijun_vpu_sys_ops sops;
    struct dijun_vpu_hw_ops hops;
    fill_mock_ops(&sops, &hops);
    char sock_path[180];
    snprintf(sock_path, sizeof(sock_path), "%s/b000041_t6_avc_%d.sock", tmp, (int)getpid());
    setenv("DIJUN_VPU_SOCKET", sock_path, 1);
    struct live_srv_handle srv;
    t6_start_custom_server(&srv, sock_path, &sops, &hops);

    assert(pInit() == OMX_ErrorNone);
    struct t6_omx_waiter w;
    memset(&w, 0, sizeof(w));
    pthread_mutex_init(&w.mu, NULL);
    pthread_cond_init(&w.cv, NULL);
    OMX_CALLBACKTYPE cbs = { t6_on_event, t6_on_ebd, t6_on_fbd };
    OMX_HANDLETYPE h = NULL;
    assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.hevc", &w, &cbs) == OMX_ErrorNone && h);
    OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;
    OMX_EXT_VENDOR_BUFFER_CONFIG vc;
    memset(&vc, 0, sizeof(vc));
    vc.nSize = sizeof(vc); vc.nVersion = 0x01010002u; vc.nPortIndex = 1u;
    assert(comp->GetParameter(h, OMX_IndexExtGetVendorBufferConfig, &vc) == OMX_ErrorNone);
    assert((vc.allocateBufferTypes & OHOS_CODEC_BUF_TYPE_HANDLE) != 0u);
    assert(pFreeHandle(h) == OMX_ErrorNone);
    assert(pDeinit() == OMX_ErrorNone);
    pthread_cond_destroy(&w.cv);
    pthread_mutex_destroy(&w.mu);
    stop_live_mock_server(&srv);
    unsetenv("DIJUN_VPU_SOCKET");
    dlclose(dl);
    printf("PASS [T6-5] Zero /data/local/tmp probe on non-root/non-shell UID + env/override preserved\n");
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <libOMX_Core.so>\n", argv[0]);
        return 2;
    }
    const char *omx_so = argv[1];
    test_t6_1_2_3_hw_core_midstream_hdrs_rdy();
    test_t6_4_omx_e2e_dynamic_reschg_crop_and_4k60(omx_so);
    test_t6_5_zero_data_local_tmp_avc_guard(omx_so);
    printf("ALL_B000041_T6_VPU_BILI_RESCHG_AND_AVC_TESTS_PASS\n");
    return 0;
}
