/* SPDX-License-Identifier: Apache-2.0
 * mock_spatial_dap_decoders.c - Host test mocks for OS4 libcodec2_soft_ddpdec.so (16ch JOC)
 * and strictly unmodified libcodec2_soft_ac4dec.so (21ch AC-4).
 * Build twice: -DMOCK_DDPDEC -> libmock_ddpdec.so, -DMOCK_AC4DEC -> libmock_ac4dec.so.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef MOCK_DDPDEC

struct mock_ddp_state {
    uint32_t magic;
    uint32_t last_len;
    uint8_t  last_hdr[8];
};

#define MOCK_DDP_MAGIC 0x44445031u

int ddpi_udc_get_default_init_ip(void *init_ip)
{
    if (!init_ip) return -1;
    uint32_t *w = (uint32_t *)init_ip;
    memset(w, 0, 72u);
    w[0] = 1u;
    w[1] = 1u;
    w[2] = 6u;
    return 0;
}

int ddpi_udc_query_init_mem(const void *init_ip, void *mem_reqs)
{
    if (!init_ip || !mem_reqs) return -1;
    uint64_t *r = (uint64_t *)mem_reqs;
    r[0] = 65536u;
    r[1] = 32768u;
    return 0;
}

int ddpi_udc_init(const void *init_ip, void *static_mem, void *scratch_mem)
{
    if (!init_ip || !static_mem || !scratch_mem) return -1;
    struct mock_ddp_state *st = (struct mock_ddp_state *)static_mem;
    memset(st, 0, sizeof(*st));
    st->magic = MOCK_DDP_MAGIC;
    return 0;
}

int ddpi_udc_close(void *hdl)
{
    if (!hdl) return -1;
    struct mock_ddp_state *st = (struct mock_ddp_state *)hdl;
    st->magic = 0u;
    return 0;
}

int ddpi_udc_get_licensetype(void *hdl, int *out_type)
{
    (void)hdl;
    if (!out_type) return -1;
    *out_type = 1; /* Verified OS4 zero-DMS constant */
    return 0;
}

int ddpi_udc_addbytes(void *hdl, const uint8_t *buf, uint32_t nbytes,
                      uint32_t *bytes_consumed, int *timeslice_complete)
{
    if (!hdl || !buf || nbytes < 7u) return -1;
    struct mock_ddp_state *st = (struct mock_ddp_state *)hdl;
    if (st->magic != MOCK_DDP_MAGIC) return -1;
    if (buf[0] != 0x0Bu || buf[1] != 0x77u) return -1;
    st->last_len = nbytes;
    memcpy(st->last_hdr, buf, nbytes < 8u ? nbytes : 8u);
    if (bytes_consumed) *bytes_consumed = nbytes;
    if (timeslice_complete) *timeslice_complete = 1;
    return 0;
}

int ddpi_udc_processtimeslice(void *hdl, void *out_pcm, void *meta)
{
    if (!hdl || !out_pcm || !meta) return -1;
    struct mock_ddp_state *st = (struct mock_ddp_state *)hdl;
    if (st->magic != MOCK_DDP_MAGIC) return -1;
    uint32_t *m = (uint32_t *)meta;
    uint32_t frames = m[0] ? m[0] : 1536u;
    uint32_t ch     = m[1] ? m[1] : 2u;
    uint32_t is_joc = m[2];
    int16_t *pcm    = (int16_t *)out_pcm;
    for (uint32_t f = 0u; f < frames; f++) {
        for (uint32_t c = 0u; c < ch; c++) {
            int32_t v = (int32_t)((f * 13u + c * 401u + (is_joc ? 700u : 200u)) & 0x1FFFu) - 4096;
            pcm[f * ch + c] = (int16_t)v;
        }
    }
    return 0;
}

struct mock_ddp_io_params {
    void          *mem0;
    void          *mem1;
    void          *mem2;
    const uint8_t *in_buf;
    int16_t       *out_pcm;
    void          *reserved_28;
    int32_t        reconfig_flag;
    uint32_t       in_bytes;
    uint32_t       bytes_consumed;
    uint32_t       sample_rate;
    uint32_t       out_samples;
    uint32_t       max_out_samples;
    int32_t        out_channels;
    int32_t        req_channels;
    int32_t        reserved_50;
    int32_t        reserved_54;
    int32_t        joc_enable;
    int32_t        joc_force_downmix;
    int32_t        is_eac3;
    int32_t        atmos_flag;
};

struct mock_ddp_wrap_hdl {
    uint32_t magic;
    int32_t  req_channels;
    int32_t  joc_enable;
};

void *ddpdec_open(void *io_ptr)
{
    struct mock_ddp_io_params *io = (struct mock_ddp_io_params *)io_ptr;
    if (!io) return NULL;
    struct mock_ddp_wrap_hdl *h = (struct mock_ddp_wrap_hdl *)calloc(1u, sizeof(*h));
    if (!h) return NULL;
    h->magic = MOCK_DDP_MAGIC;
    h->req_channels = (io->req_channels > 0) ? io->req_channels : 2;
    h->joc_enable = io->joc_enable;
    io->max_out_samples = 1536u;
    return h;
}

int ddpdec_process(void *io_ptr, void *hdl)
{
    struct mock_ddp_io_params *io = (struct mock_ddp_io_params *)io_ptr;
    if (!io || !hdl || !io->in_buf || !io->out_pcm || io->in_bytes < 7u) return 50;
    struct mock_ddp_wrap_hdl *h = (struct mock_ddp_wrap_hdl *)hdl;
    if (h->magic != MOCK_DDP_MAGIC) return 50;
    if (io->in_buf[0] != 0x0Bu || io->in_buf[1] != 0x77u) return 50;
    uint32_t ch = (uint32_t)((h->req_channels > 0 && h->req_channels <= 16) ? h->req_channels : 2);
    uint32_t frames = 1536u;
    int has_joc = 0;
    for (uint32_t i = 6u; i + 1u < io->in_bytes; i++) {
        if (io->in_buf[i] == 0x58u && io->in_buf[i + 1u] == 0x38u) {
            has_joc = 1;
            break;
        }
    }
    for (uint32_t f = 0u; f < frames; f++) {
        for (uint32_t c = 0u; c < ch; c++) {
            int32_t v = (int32_t)((f * 13u + c * 401u + (has_joc ? 700u : 200u)) & 0x1FFFu) - 4096;
            io->out_pcm[f * ch + c] = (int16_t)v;
        }
    }
    io->bytes_consumed = io->in_bytes;
    io->sample_rate = 48000u;
    io->out_samples = frames;
    io->out_channels = (int32_t)ch;
    io->atmos_flag = (has_joc && h->joc_enable) ? 1 : -1;
    io->reconfig_flag = 0;
    return 0;
}

void ddpdec_close(void *io_ptr, void *hdl)
{
    (void)io_ptr;
    if (!hdl) return;
    struct mock_ddp_wrap_hdl *h = (struct mock_ddp_wrap_hdl *)hdl;
    h->magic = 0u;
    free(h);
}

#endif /* MOCK_DDPDEC */

#ifdef MOCK_AC4DEC

struct mock_ac4_state {
    uint32_t magic;
    uint32_t sr;
    uint32_t ch;
    uint32_t last_len;
};

#define MOCK_AC4_MAGIC 0x41433432u

int dlb_ac4dec_v2_query_mem(const void *init_info, void *mem_req)
{
    if (!init_info || !mem_req) return -1;
    uint64_t *r = (uint64_t *)mem_req;
    r[0] = 65536u;
    return 0;
}

int dlb_ac4dec_v2_open(void **hdl_out, const void *init_info, void *mem)
{
    if (!hdl_out || !init_info || !mem) return -1;
    const uint32_t *cfg = (const uint32_t *)init_info;
    struct mock_ac4_state *st = (struct mock_ac4_state *)mem;
    memset(st, 0, sizeof(*st));
    st->magic = MOCK_AC4_MAGIC;
    st->sr = cfg[0] ? cfg[0] : 48000u;
    st->ch = cfg[1] ? cfg[1] : 2u;
    *hdl_out = st;
    return 0;
}

int dlb_ac4dec_v2_feed(void *hdl, const uint8_t *buf, size_t nbytes, size_t *consumed)
{
    if (!hdl || !buf || nbytes < 7u) return -1;
    struct mock_ac4_state *st = (struct mock_ac4_state *)hdl;
    if (st->magic != MOCK_AC4_MAGIC) return -1;
    if (buf[0] != 0xACu || (buf[1] != 0x40u && buf[1] != 0x41u)) return -1;
    st->last_len = (uint32_t)nbytes;
    if (consumed) *consumed = nbytes;
    return 0;
}

int dlb_ac4dec_v2_decode(void *hdl, void *out_pcm, size_t out_cap, size_t *out_frames)
{
    if (!hdl || !out_pcm || !out_frames) return -1;
    struct mock_ac4_state *st = (struct mock_ac4_state *)hdl;
    if (st->magic != MOCK_AC4_MAGIC) return -1;
    size_t frames = 1024u;
    size_t need = frames * (size_t)st->ch * sizeof(int16_t);
    if (need > out_cap) return -1;
    int16_t *pcm = (int16_t *)out_pcm;
    for (size_t f = 0u; f < frames; f++) {
        for (uint32_t c = 0u; c < st->ch; c++) {
            int32_t v = (int32_t)((f * 19u + c * 257u + 1111u) & 0x1FFFu) - 4096;
            pcm[f * st->ch + c] = (int16_t)v;
        }
    }
    *out_frames = frames;
    return 0;
}

int dlb_ac4dec_v2_close(void *hdl)
{
    if (!hdl) return -1;
    struct mock_ac4_state *st = (struct mock_ac4_state *)hdl;
    st->magic = 0u;
    return 0;
}

int dijun_mock_ac4dec_abi_v1(void)
{
    return 1;
}

#endif /* MOCK_AC4DEC */
