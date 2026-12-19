/* SPDX-License-Identifier: Apache-2.0
 * mock_swspatializer.c - Deterministic host mock of OS4 libswspatializeraidl.so pure-C CPDP ABI
 * for 5-mode sanitizer (Normal / ASan+UBSan+LSan / TSan / Clang & GCC Fortify3) verification.
 */
#include "xr_spatializer_engine.h"
#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct mock_spat_state {
    uint32_t magic;
    int64_t  sample_rate;
    int      output_mode;
    int      hp_virt_mode;
    int      lr_angle;
    int      src_dist;
    unsigned int prepared_blocks;
    unsigned int in_ch;
    const int16_t *in_base;
    int32_t  ht_q7[3];
    int      ht_active;
};

const char *dap_cpdp_get_version(void) { return "MOBILE v2.5.0-SPAT-MOCK"; }

size_t dap_cpdp_query_memory(const struct xr_spat_cpdp_init_info *info)
{
    if (!info || info->sample_rate < 32000) return 0u;
    return sizeof(struct mock_spat_state);
}

size_t dap_cpdp_query_scratch(const struct xr_spat_cpdp_init_info *info)
{
    if (!info) return 0u;
    return 4096u;
}

void *dap_cpdp_init(const struct xr_spat_cpdp_init_info *info, void *mem)
{
    if (!info || !mem) return NULL;
    struct mock_spat_state *s = (struct mock_spat_state *)mem;
    memset(s, 0, sizeof(*s));
    s->magic = 0x53504154u;
    s->sample_rate = info->sample_rate;
    s->hp_virt_mode = 2;
    s->lr_angle = 45;
    s->src_dist = 4;
    return s;
}

void dap_cpdp_shutdown(void *state)
{
    if (state) ((struct mock_spat_state *)state)->magic = 0u;
}

void dap_cpdp_clear(void *state)
{
    if (state) {
        struct mock_spat_state *s = (struct mock_spat_state *)state;
        s->prepared_blocks = 0u;
    }
}

void dap_cpdp_output_mode_set(void *state, int output_mode, unsigned int nb_ch, const int *mm)
{
    (void)nb_ch; (void)mm;
    if (state) ((struct mock_spat_state *)state)->output_mode = output_mode;
}

void dap_cpdp_headphone_virtualizer_mode_set(void *state, int v)
{
    if (state) ((struct mock_spat_state *)state)->hp_virt_mode = v;
}

void dap_cpdp_advanced_headphone_virtualizer_rendering_config_set(void *state, const int32_t *cfg8)
{
    (void)state; (void)cfg8;
}

void dap_cpdp_advanced_headphone_virtualizer_lr_angle_set(void *state, int v)
{
    if (state) ((struct mock_spat_state *)state)->lr_angle = v;
}

void dap_cpdp_headphone_virtualizer_steerer_source_distance_set(void *state, int v)
{
    if (state) ((struct mock_spat_state *)state)->src_dist = v;
}

void dap_cpdp_surround_decoder_enable_set(void *state, int v) { (void)state; (void)v; }
void dap_cpdp_de_enable_set(void *state, int v) { (void)state; (void)v; }
void dap_cpdp_de_amount_set(void *state, int v) { (void)state; (void)v; }
void dap_cpdp_volume_leveler_enable_set(void *state, int v) { (void)state; (void)v; }
void dap_cpdp_volume_leveler_amount_set(void *state, int v) { (void)state; (void)v; }
void dap_cpdp_volmax_boost_set(void *state, int v) { (void)state; (void)v; }
void dap_cpdp_regulator_enable_set(void *state, int v) { (void)state; (void)v; }

int dap_cpdp_prepare(void *state, unsigned int num_blocks, const struct xr_spat_dlb_buffer *in_buf,
                     int in_format, const void *oamd, const void *mm, const void *mave,
                     const int32_t *ht_q7, const void *a8, int a9, int a10)
{
    (void)in_format; (void)oamd; (void)mm; (void)mave; (void)a8; (void)a9; (void)a10;
    if (!state || !in_buf || !in_buf->ppdata || num_blocks == 0u || num_blocks > 8u) return 0;
    struct mock_spat_state *s = (struct mock_spat_state *)state;
    if (s->magic != 0x53504154u) return 0;
    s->prepared_blocks = num_blocks;
    s->in_ch = in_buf->nchannel;
    s->in_base = (const int16_t *)in_buf->ppdata[0];
    if (ht_q7) {
        s->ht_q7[0] = ht_q7[0];
        s->ht_q7[1] = ht_q7[1];
        s->ht_q7[2] = ht_q7[2];
        s->ht_active = 1;
    } else {
        s->ht_q7[0] = s->ht_q7[1] = s->ht_q7[2] = 0;
        s->ht_active = 0;
    }
    return 2;
}

struct xr_spat_cpdp_metadata dap_cpdp_process(void *state, const struct xr_spat_dlb_buffer *out_buf, void *scratch)
{
    struct xr_spat_cpdp_metadata meta;
    memset(&meta, 0, sizeof(meta));
    (void)scratch;
    if (!state || !out_buf || !out_buf->ppdata) return meta;
    struct mock_spat_state *s = (struct mock_spat_state *)state;
    size_t blk = (s->sample_rate > 48000) ? 512u : 256u;
    size_t frames = (size_t)s->prepared_blocks * blk;
    int16_t *out = (int16_t *)out_buf->ppdata[0];

    /* Physically consistent head-tracking ILD pan based on Q7 yaw/pitch/roll */
    double yaw_deg = -(double)s->ht_q7[0] / 128.0;
    double pitch_deg = (double)s->ht_q7[1] / 128.0;
    double roll_deg = -(double)s->ht_q7[2] / 128.0;
    double pan = sin(yaw_deg * 3.141592653589793 / 180.0); /* +yaw (turn head left) -> sound shifts right */
    double tilt = 1.0 - 0.12 * fabs(sin(pitch_deg * 3.141592653589793 / 180.0));
    double gl = tilt * (1.0 - 0.45 * pan - 0.08 * sin(roll_deg * 3.141592653589793 / 180.0));
    double gr = tilt * (1.0 + 0.45 * pan + 0.08 * sin(roll_deg * 3.141592653589793 / 180.0));

    for (size_t i = 0u; i < frames; i++) {
        double l_in = 0.0, r_in = 0.0;
        if (s->in_ch == 6u) {
            const int16_t *f = s->in_base + i * 6u;
            double c = (double)f[2] * 0.707;
            l_in = (double)f[0] + c + (double)f[4] * 0.5;
            r_in = (double)f[1] + c + (double)f[5] * 0.5;
        } else {
            l_in = (double)s->in_base[i * 2u + 0u];
            r_in = (double)s->in_base[i * 2u + 1u];
        }
        double ol = l_in * gl;
        double or_v = r_in * gr;
        if (ol > 32767.0) ol = 32767.0;
        if (ol < -32768.0) ol = -32768.0;
        if (or_v > 32767.0) or_v = 32767.0;
        if (or_v < -32768.0) or_v = -32768.0;
        out[i * 2u + 0u] = (int16_t)ol;
        out[i * 2u + 1u] = (int16_t)or_v;
    }
    meta.words[0] = frames;
    return meta;
}
