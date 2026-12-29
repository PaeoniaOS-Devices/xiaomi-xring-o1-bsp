/* SPDX-License-Identifier: Apache-2.0
 * mock_swdap.c - Host test mock matching the EXACT verified OS4.0.5.0 libswdapaidl.so
 * (spatial audio effect / MOBILE v2.5.0) pure-C dap_cpdp_* ABI:
 *   - 1-arg size_t dap_cpdp_query_memory/scratch(const struct xr_dap_cpdp_init_info *)
 *   - void *dap_cpdp_init(const struct xr_dap_cpdp_init_info *, void *mem)
 *   - 4-arg dap_cpdp_output_mode_set(state, output_mode, nb_ch, mix_matrix)
 *   - 11-arg int dap_cpdp_prepare(...) -> returns output channel count
 *   - 40B struct-by-value dap_cpdp_process(state, out_buf, scratch)
 */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct xr_dap_cpdp_init_info {
    int64_t     sample_rate;
    uint32_t    mode;
    uint32_t    field_0c;
    uint32_t    field_10;
    uint32_t    field_14;
    const char *license_str;
    uint64_t    field_20;
    uint32_t    field_28;
    uint32_t    mode_dup;
    uint32_t    virt_flag;
    uint32_t    field_34;
    uint32_t    field_38;
    uint32_t    field_3c;
};

struct xr_dlb_buffer {
    unsigned int nchannel;
    uint32_t     pad0;
    ptrdiff_t    nstride;
    int          data_type;
    uint32_t     pad1;
    void       **ppdata;
};

struct xr_dap_cpdp_metadata {
    uint64_t words[5];
};

#define MOCK_DAP_MAGIC 0x44415833u /* 'DAX3' */
#define MOCK_DAP_MAX_FRAMES (256u * 8u)

struct mock_dap_state {
    uint32_t magic;
    int64_t  sample_rate;
    uint32_t mode;
    int      output_mode;
    unsigned int nb_out_ch;
    int      surround_boost;
    int      surround_decoder_enable;
    int      de_enable;
    int      de_amount;
    int      vl_enable;
    int      vl_amount;
    int      vl_in_target;
    int      vl_out_target;
    int      volmax_boost;
    int      calibration_boost;
    int      ieq_enable;
    int      ieq_amount;
    int      bass_enable;
    int      bass_boost;
    int      bass_cutoff;
    int      virtual_bass_mode;
    int      regulator_enable;
    int      audio_optimizer_enable;
    unsigned int pending_blocks;
    unsigned int prepare_calls;
    int16_t  staged_in[MOCK_DAP_MAX_FRAMES * 2u];
    uint64_t frames_processed;
};

const char *dap_cpdp_get_version(void)
{
    return "MOBILE v2.5.0-MOCK";
}

size_t dap_cpdp_query_memory(const struct xr_dap_cpdp_init_info *cfg)
{
    if (!cfg) return 0u;
    if (cfg->sample_rate != 32000 && cfg->sample_rate != 44100 && cfg->sample_rate != 48000) {
        return 0u;
    }
    return sizeof(struct mock_dap_state) + 64u;
}

size_t dap_cpdp_query_scratch(const struct xr_dap_cpdp_init_info *cfg)
{
    if (!cfg) return 0u;
    return 4096u;
}

void *dap_cpdp_init(const struct xr_dap_cpdp_init_info *cfg, void *mem)
{
    if (!cfg || !mem) return NULL;
    if (cfg->sample_rate != 32000 && cfg->sample_rate != 44100 && cfg->sample_rate != 48000) {
        return NULL;
    }
    /* Return an interior aligned handle (+16B) just like real libswdapaidl.so to verify raw_mem vs state separation */
    uintptr_t base = (uintptr_t)mem;
    uintptr_t aligned = (base + 16u + 15u) & ~(uintptr_t)15u;
    struct mock_dap_state *st = (struct mock_dap_state *)aligned;
    memset(st, 0, sizeof(*st));
    st->magic = MOCK_DAP_MAGIC;
    st->sample_rate = cfg->sample_rate;
    st->mode = cfg->mode;
    st->output_mode = 1;
    st->nb_out_ch = 2u;
    return st;
}

void dap_cpdp_shutdown(void *state)
{
    if (!state) return;
    struct mock_dap_state *st = (struct mock_dap_state *)state;
    st->magic = 0u;
}

void dap_cpdp_clear(void *state)
{
    if (!state) return;
    struct mock_dap_state *st = (struct mock_dap_state *)state;
    st->pending_blocks = 0u;
    memset(st->staged_in, 0, sizeof(st->staged_in));
}

void dap_cpdp_output_mode_set(void *state, int output_mode,
                              unsigned int nb_output_channels,
                              const int *mix_matrix)
{
    (void)mix_matrix;
    if (!state) return;
    struct mock_dap_state *st = (struct mock_dap_state *)state;
    if (st->magic != MOCK_DAP_MAGIC) return;
    st->output_mode = output_mode;
    st->nb_out_ch = nb_output_channels ? nb_output_channels : 2u;
}

void dap_cpdp_surround_boost_set(void *state, int val) {
    if (!state) return;
    ((struct mock_dap_state *)state)->surround_boost = val;
}
void dap_cpdp_surround_decoder_enable_set(void *state, int val) {
    if (!state) return;
    ((struct mock_dap_state *)state)->surround_decoder_enable = val;
}
void dap_cpdp_de_enable_set(void *state, int val) {
    if (!state) return;
    ((struct mock_dap_state *)state)->de_enable = val;
}
void dap_cpdp_de_amount_set(void *state, int val) {
    if (!state) return;
    ((struct mock_dap_state *)state)->de_amount = val;
}
void dap_cpdp_volume_leveler_enable_set(void *state, int val) {
    if (!state) return;
    ((struct mock_dap_state *)state)->vl_enable = val;
}
void dap_cpdp_volume_leveler_amount_set(void *state, int val) {
    if (!state) return;
    ((struct mock_dap_state *)state)->vl_amount = val;
}
void dap_cpdp_volume_leveler_in_target_set(void *state, int val) {
    if (!state) return;
    ((struct mock_dap_state *)state)->vl_in_target = val;
}
void dap_cpdp_volume_leveler_out_target_set(void *state, int val) {
    if (!state) return;
    ((struct mock_dap_state *)state)->vl_out_target = val;
}
void dap_cpdp_volmax_boost_set(void *state, int val) {
    if (!state) return;
    ((struct mock_dap_state *)state)->volmax_boost = val;
}
void dap_cpdp_calibration_boost_set(void *state, int val) {
    if (!state) return;
    ((struct mock_dap_state *)state)->calibration_boost = val;
}
void dap_cpdp_ieq_enable_set(void *state, int val) {
    if (!state) return;
    ((struct mock_dap_state *)state)->ieq_enable = val;
}
void dap_cpdp_ieq_amount_set(void *state, int val) {
    if (!state) return;
    ((struct mock_dap_state *)state)->ieq_amount = val;
}
void dap_cpdp_bass_enhancer_enable_set(void *state, int val) {
    if (!state) return;
    ((struct mock_dap_state *)state)->bass_enable = val;
}
void dap_cpdp_bass_enhancer_boost_set(void *state, int val) {
    if (!state) return;
    ((struct mock_dap_state *)state)->bass_boost = val;
}
void dap_cpdp_bass_enhancer_cutoff_frequency_set(void *state, int val) {
    if (!state) return;
    ((struct mock_dap_state *)state)->bass_cutoff = val;
}
void dap_cpdp_virtual_bass_mode_set(void *state, int val) {
    if (!state) return;
    ((struct mock_dap_state *)state)->virtual_bass_mode = val;
}
void dap_cpdp_regulator_enable_set(void *state, int val) {
    if (!state) return;
    ((struct mock_dap_state *)state)->regulator_enable = val;
}
void dap_cpdp_audio_optimizer_enable_set(void *state, int val) {
    if (!state) return;
    ((struct mock_dap_state *)state)->audio_optimizer_enable = val;
}

int dap_cpdp_prepare(void *state,
                     unsigned int num_blocks,
                     const struct xr_dlb_buffer *in_buf,
                     int in_format,
                     const void *oamd,
                     const void *mi_meta,
                     const void *downmix,
                     const void *ht_param,
                     const void *arg8_null,
                     int arg9_zero,
                     int arg10_zero)
{
    (void)oamd; (void)mi_meta; (void)downmix; (void)ht_param;
    (void)arg8_null; (void)arg9_zero; (void)arg10_zero;
    if (!state || !in_buf || !in_buf->ppdata) return -1;
    struct mock_dap_state *st = (struct mock_dap_state *)state;
    if (st->magic != MOCK_DAP_MAGIC) return -1;

    /* Allow unit tests to inject prepare failure cleanly */
    const char *fail_env = getenv("DIJUN_MOCK_SWDAP_FAIL_PREPARE");
    if (fail_env && fail_env[0] == '1') return -1;
    st->prepare_calls++;
    const char *fail_after = getenv("DIJUN_MOCK_SWDAP_FAIL_PREPARE_AFTER");
    if (fail_after && fail_after[0] != '\0') {
        long limit = strtol(fail_after, NULL, 10);
        if (limit > 0 && st->prepare_calls > (unsigned int)limit) {
            return -1;
        }
    }

    if (num_blocks < 1u || num_blocks > 8u) return -1;
    if (in_buf->nchannel != 2u || in_buf->data_type != 4 || in_format != 0x22) return -1;

    size_t nframes = (size_t)num_blocks * 256u;
    const int16_t *ch0 = (const int16_t *)in_buf->ppdata[0];
    const int16_t *ch1 = (const int16_t *)in_buf->ppdata[1];
    if (!ch0 || !ch1) return -1;

    for (size_t f = 0u; f < nframes; f++) {
        st->staged_in[f * 2u]      = ch0[f * (size_t)in_buf->nstride];
        st->staged_in[f * 2u + 1u] = ch1[f * (size_t)in_buf->nstride];
    }
    st->pending_blocks = num_blocks;
    return (int)st->nb_out_ch;
}

struct xr_dap_cpdp_metadata dap_cpdp_process(void *state,
                                           const struct xr_dlb_buffer *out_buf,
                                           void *scratch)
{
    struct xr_dap_cpdp_metadata md;
    memset(&md, 0, sizeof(md));
    md.words[0] = 0x7fffffffULL;
    md.words[1] = 0x7fffffffULL;
    if (!state || !out_buf || !out_buf->ppdata || !scratch) return md;
    struct mock_dap_state *st = (struct mock_dap_state *)state;
    if (st->magic != MOCK_DAP_MAGIC || st->pending_blocks == 0u || out_buf->nchannel != 2u) {
        return md;
    }

    int16_t *o0 = (int16_t *)out_buf->ppdata[0];
    int16_t *o1 = (int16_t *)out_buf->ppdata[1];
    if (!o0 || !o1) return md;

    size_t nframes = (size_t)st->pending_blocks * 256u;
    const char *id_env = getenv("DIJUN_MOCK_SWDAP_IDENTITY");
    if (id_env && id_env[0] == '1') {
        for (size_t f = 0u; f < nframes; f++) {
            o0[f * (size_t)out_buf->nstride] = st->staged_in[f * 2u];
            o1[f * (size_t)out_buf->nstride] = st->staged_in[f * 2u + 1u];
        }
        st->frames_processed += nframes;
        st->pending_blocks = 0u;
        md.words[2] = st->frames_processed;
        return md;
    }

    /* Reflect profile & endpoint tuning deterministically (mid/side + dialog + virtual bass contour) */
    int mid_scale  = 104 + (st->de_enable ? (st->de_amount / 2) : 0) + (st->ieq_enable ? 3 : 0);
    int side_scale = 118 + (st->surround_boost / 4) + (st->virtual_bass_mode ? 4 : 0);

    for (size_t f = 0u; f < nframes; f++) {
        int32_t l = st->staged_in[f * 2u];
        int32_t r = st->staged_in[f * 2u + 1u];
        int32_t mid  = (l + r) / 2;
        int32_t side = (l - r) / 2;
        int32_t nl = (mid * mid_scale + side * side_scale) / 100;
        int32_t nr = (mid * mid_scale - side * side_scale) / 100;
        if (nl > 32767) nl = 32767;
        if (nl < -32768) nl = -32768;
        if (nr > 32767) nr = 32767;
        if (nr < -32768) nr = -32768;
        o0[f * (size_t)out_buf->nstride] = (int16_t)nl;
        o1[f * (size_t)out_buf->nstride] = (int16_t)nr;
    }
    st->frames_processed += nframes;
    st->pending_blocks = 0u;
    md.words[2] = st->frames_processed;
    return md;
}
