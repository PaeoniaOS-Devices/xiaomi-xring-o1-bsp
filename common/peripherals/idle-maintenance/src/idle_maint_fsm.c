/* SPDX-License-Identifier: Apache-2.0 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "idle_maint_util.h"

#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

struct DijunImCtx {
    pthread_mutex_t       mu;
    DijunImConfig         cfg;
    DijunImOps            ops;
    DijunImState          state;
    bool                  cycle_running;
    uint32_t              gate_mask;
    uint32_t              last_reason_mask;
    uint64_t              mono_hwm_ms;
    bool                  have_clock;
    bool                  screen_off_tracking;
    uint64_t              screen_off_since_ms;

    /* Cooldown & backoff tracked independently of state (unbypassable by CANCEL) */
    bool                  cooldown_active;
    uint64_t              cooldown_start_ms;
    uint64_t              cooldown_dur_ms;
    uint64_t              cooldown_until_ms;
    bool                  cooldown_pending_anchor;
    uint64_t              cooldown_pending_rem_ms;

    bool                  backoff_active;
    uint64_t              backoff_start_ms;
    uint64_t              backoff_dur_ms;
    uint64_t              abort_backoff_until_ms;

    uint64_t              completed_cycles;
    uint64_t              aborted_cycles;
    uint64_t              clock_rollback_count;
    uint64_t              cancel_count;
    bool                  manual_trigger_pending;
    DijunImAntiAgingModel aa_model;
    DijunImStageStats     stage_stats[4]; /* FBO, CLD, ANTIAGING, PREFETCH */
    char                  last_diag[DIJUN_IM_DIAG_MAX];
    _Atomic bool          cancel_flag;
};

typedef struct PrefetchAbortCtx {
    DijunImCtx          *ctx;
    const DijunImConfig *cfg;
    const DijunImOps    *ops;
    uint32_t             last_reasons;
} PrefetchAbortCtx;

static int stage_index(DijunImState st)
{
    switch (st) {
    case DIJUN_IM_STATE_RUNNING_FBO:       return 0;
    case DIJUN_IM_STATE_RUNNING_CLD:       return 1;
    case DIJUN_IM_STATE_RUNNING_ANTIAGING: return 2;
    case DIJUN_IM_STATE_RUNNING_PREFETCH:  return 3;
    default:                               return -1;
    }
}

static bool window_active(bool active, uint64_t start_ms, uint64_t dur_ms,
                          uint64_t until_ms, uint64_t now_ms)
{
    if (!active || dur_ms == 0u) {
        return false;
    }
    /* Saturated UINT64_MAX deadline never expires even when now_ms == UINT64_MAX */
    if (until_ms == UINT64_MAX) {
        return true;
    }
    if (now_ms < start_ms) {
        return true;
    }
    return (now_ms - start_ms) < dur_ms;
}

static void save_state_persisted(const DijunImConfig *cfg, uint64_t completed_cycles,
                                 bool cooldown_active)
{
    if (!cfg || cfg->state_path[0] == '\0') {
        return;
    }
    time_t now_t = time(NULL);
    uint64_t wall_sec = (now_t > 0) ? (uint64_t)now_t : 0u;
    if (!cooldown_active) {
        wall_sec = 0u;
    }
    char buf[160];
    int n = snprintf(buf, sizeof(buf),
                     "last_complete_wall_sec=%llu\ncooldown_sec=%u\ncompleted_cycles=%llu\n",
                     (unsigned long long)wall_sec,
                     (unsigned)cfg->cooldown_sec,
                     (unsigned long long)completed_cycles);
    if (n > 0 && n < (int)sizeof(buf)) {
        (void)im_write_state_atomic(cfg->state_path, buf, (size_t)n);
    }
}

static void load_state_persisted(DijunImCtx *ctx)
{
    if (!ctx || ctx->cfg.state_path[0] == '\0') {
        return;
    }
    char buf[512];
    size_t n = 0u;
    if (im_read_file_exact_no_symlink(ctx->cfg.state_path, buf, sizeof(buf), &n) != 0) {
        return;
    }
    uint64_t saved_wall = 0u;
    uint64_t saved_cd = 0u;
    uint64_t saved_done = 0u;
    size_t pos = 0u;
    while (pos < n) {
        size_t nl = pos;
        while (nl < n && buf[nl] != '\n') {
            ++nl;
        }
        size_t llen = nl - pos;
        const char *ln = buf + pos;
        if (llen > 23u && memcmp(ln, "last_complete_wall_sec=", 23u) == 0) {
            (void)im_parse_u64_strict(ln + 23u, llen - 23u, &saved_wall);
        } else if (llen > 13u && memcmp(ln, "cooldown_sec=", 13u) == 0) {
            (void)im_parse_u64_strict(ln + 13u, llen - 13u, &saved_cd);
        } else if (llen > 17u && memcmp(ln, "completed_cycles=", 17u) == 0) {
            (void)im_parse_u64_strict(ln + 17u, llen - 17u, &saved_done);
        }
        pos = (nl < n) ? (nl + 1u) : n;
    }
    ctx->completed_cycles = saved_done;
    if (saved_wall > 0u && ctx->cfg.cooldown_sec > 0u) {
        uint64_t eff_cd = (saved_cd > 0u) ? saved_cd : (uint64_t)ctx->cfg.cooldown_sec;
        time_t now_t = time(NULL);
        uint64_t now_wall = (now_t > 0) ? (uint64_t)now_t : 0u;
        uint64_t rem_sec = 0u;
        if (now_wall < saved_wall) {
            /* Wall clock jumped backward across reboot: preserve full cooldown */
            ctx->clock_rollback_count++;
            rem_sec = eff_cd;
        } else if ((now_wall - saved_wall) < eff_cd) {
            rem_sec = eff_cd - (now_wall - saved_wall);
        }
        if (rem_sec > 0u) {
            ctx->cooldown_active = true;
            ctx->cooldown_pending_anchor = true;
            ctx->cooldown_pending_rem_ms = im_sat_mul_u64(rem_sec, 1000u);
            ctx->cooldown_dur_ms = ctx->cooldown_pending_rem_ms;
            ctx->state = DIJUN_IM_STATE_COOLDOWN;
            im_set_diag(ctx->last_diag, sizeof(ctx->last_diag), "cooldown_restored_from_state");
        }
    }
}

static bool sample_live_if_enabled(const DijunImConfig *cfg, const DijunImOps *ops,
                                   const DijunImTelemetry *fallback,
                                   DijunImTelemetry *out, uint32_t *out_gates,
                                   uint32_t *out_reasons)
{
    char tdiag[DIJUN_IM_DIAG_MAX];
    int rc = 0;
    if (ops->sample_telemetry) {
        rc = ops->sample_telemetry(cfg, out, tdiag, sizeof(tdiag), ops->user);
    } else if (cfg->sysroot[0] != '\0') {
        rc = dijun_im_sample_telemetry(cfg, out, tdiag, sizeof(tdiag));
    } else {
        *out = *fallback;
        *out_gates = dijun_im_eval_gates(cfg, out, out_reasons);
        return true;
    }
    if (rc != 0) {
        *out_gates = 0u;
        *out_reasons = DIJUN_IM_REASON_CANCELLED;
        return false;
    }
    *out_gates = dijun_im_eval_gates(cfg, out, out_reasons);
    return true;
}

uint32_t dijun_im_abi_version(void)
{
    return DIJUN_IM_ABI_VERSION;
}

const char *dijun_im_state_name(DijunImState st)
{
    switch (st) {
    case DIJUN_IM_STATE_IDLE:              return "IDLE";
    case DIJUN_IM_STATE_ARMED:             return "ARMED";
    case DIJUN_IM_STATE_RUNNING_FBO:       return "RUNNING_FBO";
    case DIJUN_IM_STATE_RUNNING_CLD:       return "RUNNING_CLD";
    case DIJUN_IM_STATE_RUNNING_ANTIAGING: return "RUNNING_ANTIAGING";
    case DIJUN_IM_STATE_RUNNING_PREFETCH:  return "RUNNING_PREFETCH";
    case DIJUN_IM_STATE_COOLDOWN:          return "COOLDOWN";
    case DIJUN_IM_STATE_ABORTED:           return "ABORTED";
    default:                               return "UNKNOWN";
    }
}

uint32_t dijun_im_eval_gates(const DijunImConfig *cfg,
                             const DijunImTelemetry *tel,
                             uint32_t *out_reason_mask)
{
    uint32_t gates = 0u;
    uint32_t reasons = DIJUN_IM_REASON_NONE;
    if (!cfg || !tel) {
        if (out_reason_mask) {
            *out_reason_mask = DIJUN_IM_REASON_TEMP_UNKNOWN | DIJUN_IM_REASON_SCREEN_ON;
        }
        return 0u;
    }

    if (tel->screen_known && !tel->screen_on) {
        gates |= DIJUN_IM_GATE_SCREEN_OFF;
    } else {
        reasons |= DIJUN_IM_REASON_SCREEN_ON;
    }

    bool charge_ok = true;
    if (!tel->charging) {
        charge_ok = false;
        reasons |= DIJUN_IM_REASON_UNPLUGGED;
    }
    if (!tel->battery_present) {
        charge_ok = false;
        reasons |= DIJUN_IM_REASON_BATT_MISSING;
    }
    if (tel->typec_lpd_active) {
        charge_ok = false;
        reasons |= DIJUN_IM_REASON_LPD_ALERT;
    }
    if (tel->typec_antiburn_active) {
        charge_ok = false;
        reasons |= DIJUN_IM_REASON_ANTIBURN_ALERT;
    }
    if (charge_ok) {
        gates |= DIJUN_IM_GATE_CHARGING_SAFE;
    }

    if (tel->battery_pct >= cfg->min_battery_pct && tel->battery_pct <= 100) {
        gates |= DIJUN_IM_GATE_BATTERY_SOC;
    } else {
        reasons |= DIJUN_IM_REASON_LOW_SOC;
    }

    bool temp_ok = true;
    if (!tel->batt_temp_valid || !tel->board_temp_valid) {
        temp_ok = false;
        reasons |= DIJUN_IM_REASON_TEMP_UNKNOWN;
    } else {
        if (tel->batt_temp_tenth_c > cfg->max_batt_temp_tenth_c) {
            temp_ok = false;
            reasons |= DIJUN_IM_REASON_BATT_HOT;
        }
        if (tel->board_temp_tenth_c > cfg->max_board_temp_tenth_c) {
            temp_ok = false;
            reasons |= DIJUN_IM_REASON_BOARD_HOT;
        }
    }
    if (temp_ok) {
        gates |= DIJUN_IM_GATE_THERMAL_SAFE;
    }

    bool idle_ok = true;
    if (tel->foreground_active) {
        idle_ok = false;
        reasons |= DIJUN_IM_REASON_FOREGROUND;
    }
    if (tel->load_x100 > cfg->max_load_x100) {
        idle_ok = false;
        reasons |= DIJUN_IM_REASON_HIGH_LOAD;
    }
    if (idle_ok) {
        gates |= DIJUN_IM_GATE_SYSTEM_IDLE;
    }

    if (out_reason_mask) {
        *out_reason_mask = reasons;
    }
    return gates;
}

bool im_ctx_is_cancel_or_preempted(void *abort_ctx)
{
    PrefetchAbortCtx *pa = (PrefetchAbortCtx *)abort_ctx;
    if (!pa || !pa->ctx) {
        return true;
    }
    if (atomic_load_explicit(&pa->ctx->cancel_flag, memory_order_acquire)) {
        return true;
    }
    if (pa->ops && pa->cfg && (pa->ops->sample_telemetry || pa->cfg->sysroot[0] != '\0')) {
        DijunImTelemetry live;
        DijunImTelemetry dummy;
        memset(&dummy, 0, sizeof(dummy));
        uint32_t g = 0u;
        uint32_t r = 0u;
        if (!sample_live_if_enabled(pa->cfg, pa->ops, &dummy, &live, &g, &r) ||
            g != DIJUN_IM_GATE_ALL) {
            pa->last_reasons = r;
            atomic_store_explicit(&pa->ctx->cancel_flag, true, memory_order_release);
            return true;
        }
    }
    return false;
}

DijunImCtx *dijun_im_create(const DijunImConfig *cfg, const DijunImOps *ops)
{
    if (!cfg) {
        return NULL;
    }
    char err[64];
    if (dijun_im_config_validate(cfg, err, sizeof(err)) != 0) {
        return NULL;
    }
    DijunImCtx *ctx = (DijunImCtx *)calloc(1u, sizeof(*ctx));
    if (!ctx) {
        return NULL;
    }
    if (pthread_mutex_init(&ctx->mu, NULL) != 0) {
        free(ctx);
        return NULL;
    }
    ctx->cfg = *cfg;
    if (ops) {
        ctx->ops = *ops;
    }
    ctx->state = DIJUN_IM_STATE_IDLE;
    ctx->aa_model.recommended_charge_cap_pct = 100;
    atomic_init(&ctx->cancel_flag, false);
    im_set_diag(ctx->last_diag, sizeof(ctx->last_diag), "init_idle");
    load_state_persisted(ctx);
    return ctx;
}

void dijun_im_destroy(DijunImCtx *ctx)
{
    if (!ctx) {
        return;
    }
    (void)pthread_mutex_destroy(&ctx->mu);
    free(ctx);
}

static uint64_t advance_mono_hwm_locked(DijunImCtx *ctx, uint64_t raw_mono_ms,
                                        bool *rolled_back)
{
    if (rolled_back) {
        *rolled_back = false;
    }
    if (!ctx->have_clock) {
        ctx->have_clock = true;
        ctx->mono_hwm_ms = raw_mono_ms;
        if (ctx->cooldown_pending_anchor) {
            ctx->cooldown_pending_anchor = false;
            ctx->cooldown_start_ms = raw_mono_ms;
            ctx->cooldown_until_ms = im_sat_add_u64(raw_mono_ms, ctx->cooldown_pending_rem_ms);
        }
        return raw_mono_ms;
    }
    if (raw_mono_ms < ctx->mono_hwm_ms) {
        if (ctx->clock_rollback_count < UINT64_MAX) {
            ctx->clock_rollback_count++;
        }
        if (rolled_back) {
            *rolled_back = true;
        }
        return ctx->mono_hwm_ms;
    }
    ctx->mono_hwm_ms = raw_mono_ms;
    return raw_mono_ms;
}

static void invoke_rollback(const DijunImConfig *cfg, const DijunImOps *ops,
                            DijunImState st)
{
    switch (st) {
    case DIJUN_IM_STATE_RUNNING_FBO:
        if (ops->rollback_fbo) {
            ops->rollback_fbo(cfg, ops->user);
        } else {
            dijun_im_adapter_rollback_fbo(cfg);
        }
        break;
    case DIJUN_IM_STATE_RUNNING_CLD:
        if (ops->rollback_cld) {
            ops->rollback_cld(cfg, ops->user);
        } else {
            dijun_im_adapter_rollback_cld(cfg);
        }
        break;
    case DIJUN_IM_STATE_RUNNING_ANTIAGING:
        if (ops->rollback_antiaging) {
            ops->rollback_antiaging(cfg, ops->user);
        } else {
            im_adapter_rollback_antiaging_internal(cfg);
        }
        break;
    case DIJUN_IM_STATE_RUNNING_PREFETCH:
        if (ops->rollback_prefetch) {
            ops->rollback_prefetch(cfg, ops->user);
        }
        break;
    default:
        break;
    }
}

static int run_single_stage(PrefetchAbortCtx *pa, DijunImState st,
                            const DijunImConfig *cfg, const DijunImOps *ops,
                            const DijunImTelemetry *tel,
                            DijunImAntiAgingModel *aa_io,
                            uint64_t *out_bytes, char *diag, size_t diag_cap)
{
    switch (st) {
    case DIJUN_IM_STATE_RUNNING_FBO:
        if (ops->run_fbo) {
            return ops->run_fbo(cfg, tel, diag, diag_cap, ops->user);
        }
        return dijun_im_adapter_run_fbo(cfg, tel, diag, diag_cap);
    case DIJUN_IM_STATE_RUNNING_CLD:
        if (ops->run_cld) {
            return ops->run_cld(cfg, tel, diag, diag_cap, ops->user);
        }
        return dijun_im_adapter_run_cld(cfg, tel, diag, diag_cap);
    case DIJUN_IM_STATE_RUNNING_ANTIAGING:
        if (ops->run_antiaging) {
            return ops->run_antiaging(cfg, tel, aa_io, diag, diag_cap, ops->user);
        }
        return dijun_im_adapter_run_antiaging(cfg, tel, aa_io, diag, diag_cap);
    case DIJUN_IM_STATE_RUNNING_PREFETCH:
        if (ops->run_prefetch) {
            return ops->run_prefetch(cfg, im_ctx_is_cancel_or_preempted, pa,
                                     out_bytes, diag, diag_cap, ops->user);
        }
        return dijun_im_adapter_run_prefetch(cfg, im_ctx_is_cancel_or_preempted, pa,
                                             out_bytes, diag, diag_cap);
    default:
        return -EINVAL;
    }
}

static void record_abort_locked(DijunImCtx *ctx, int rolled_back_idx,
                                uint64_t now_ms, uint32_t reasons,
                                const char *diag)
{
    if (rolled_back_idx >= 0 && rolled_back_idx < 4) {
        ctx->stage_stats[rolled_back_idx].aborts++;
        ctx->stage_stats[rolled_back_idx].rollbacks++;
        ctx->stage_stats[rolled_back_idx].last_rc = -ECANCELED;
        im_set_diag(ctx->stage_stats[rolled_back_idx].last_diag,
                    sizeof(ctx->stage_stats[rolled_back_idx].last_diag), diag);
    }
    ctx->state = DIJUN_IM_STATE_ABORTED;
    ctx->cycle_running = false;
    ctx->last_reason_mask |= reasons;
    if (ctx->aborted_cycles < UINT64_MAX) {
        ctx->aborted_cycles++;
    }
    uint64_t backoff_ms = im_sat_mul_u64((uint64_t)ctx->cfg.abort_backoff_sec, 1000u);
    ctx->backoff_active = (backoff_ms > 0u);
    ctx->backoff_start_ms = now_ms;
    ctx->backoff_dur_ms = backoff_ms;
    ctx->abort_backoff_until_ms = im_sat_add_u64(now_ms, backoff_ms);
    ctx->manual_trigger_pending = false;
    im_set_diag(ctx->last_diag, sizeof(ctx->last_diag), diag);
}

int dijun_im_step(DijunImCtx *ctx, const DijunImTelemetry *tel,
                  uint64_t raw_mono_ms)
{
    if (!ctx || !tel) {
        return -EINVAL;
    }

    DijunImConfig cfg_snap;
    DijunImOps ops_snap;
    DijunImAntiAgingModel aa_snap;
    bool rolled_back = false;

    pthread_mutex_lock(&ctx->mu);
    uint64_t now_ms = advance_mono_hwm_locked(ctx, raw_mono_ms, &rolled_back);
    if (rolled_back) {
        ctx->last_reason_mask |= DIJUN_IM_REASON_CLOCK_ROLLBACK;
    }

    uint32_t reasons = DIJUN_IM_REASON_NONE;
    uint32_t gates = dijun_im_eval_gates(&ctx->cfg, tel, &reasons);
    ctx->gate_mask = gates;

    /* P0-4: Prevent concurrent re-entry and preempt active cycle on gate breach */
    if (ctx->cycle_running) {
        if (gates != DIJUN_IM_GATE_ALL) {
            ctx->last_reason_mask |= reasons;
            atomic_store_explicit(&ctx->cancel_flag, true, memory_order_release);
        }
        pthread_mutex_unlock(&ctx->mu);
        return -EBUSY;
    }

    /* Track continuous screen-off duration using monotonic high-watermark clock */
    if ((gates & DIJUN_IM_GATE_SCREEN_OFF) != 0u) {
        if (!ctx->screen_off_tracking) {
            ctx->screen_off_tracking = true;
            ctx->screen_off_since_ms = now_ms;
        }
    } else {
        ctx->screen_off_tracking = false;
        ctx->screen_off_since_ms = 0u;
    }

    uint64_t screen_off_ms = ctx->screen_off_tracking ? (now_ms - ctx->screen_off_since_ms) : 0u;
    uint64_t req_off_ms = im_sat_mul_u64((uint64_t)ctx->cfg.min_screen_off_sec, 1000u);

    bool in_backoff = window_active(ctx->backoff_active, ctx->backoff_start_ms,
                                    ctx->backoff_dur_ms, ctx->abort_backoff_until_ms, now_ms);
    if (!in_backoff) {
        ctx->backoff_active = false;
    }
    bool in_cooldown = window_active(ctx->cooldown_active, ctx->cooldown_start_ms,
                                     ctx->cooldown_dur_ms, ctx->cooldown_until_ms, now_ms);
    if (!in_cooldown) {
        ctx->cooldown_active = false;
    }

    /* P0-4: CANCEL never clears active cooldown or abort backoff! */
    if (atomic_load_explicit(&ctx->cancel_flag, memory_order_acquire)) {
        atomic_store_explicit(&ctx->cancel_flag, false, memory_order_release);
        ctx->manual_trigger_pending = false;
        ctx->last_reason_mask = DIJUN_IM_REASON_CANCELLED;
        if (in_cooldown) {
            ctx->state = DIJUN_IM_STATE_COOLDOWN;
            ctx->last_reason_mask |= DIJUN_IM_REASON_COOLDOWN;
        } else if (in_backoff) {
            ctx->state = DIJUN_IM_STATE_ABORTED;
        } else {
            ctx->state = DIJUN_IM_STATE_IDLE;
        }
        im_set_diag(ctx->last_diag, sizeof(ctx->last_diag), "cancel_cleared");
        pthread_mutex_unlock(&ctx->mu);
        return -ECANCELED;
    }

    if (in_backoff) {
        ctx->state = DIJUN_IM_STATE_ABORTED;
        pthread_mutex_unlock(&ctx->mu);
        return -EBUSY;
    }

    if (in_cooldown) {
        ctx->state = DIJUN_IM_STATE_COOLDOWN;
        ctx->last_reason_mask = DIJUN_IM_REASON_COOLDOWN;
        pthread_mutex_unlock(&ctx->mu);
        return 0;
    }

    if (gates != DIJUN_IM_GATE_ALL) {
        ctx->state = DIJUN_IM_STATE_IDLE;
        ctx->last_reason_mask = reasons;
        ctx->manual_trigger_pending = false;
        im_set_diag(ctx->last_diag, sizeof(ctx->last_diag), "gates_blocked");
        pthread_mutex_unlock(&ctx->mu);
        return 0;
    }

    if (ctx->state == DIJUN_IM_STATE_IDLE || ctx->state == DIJUN_IM_STATE_COOLDOWN ||
        ctx->state == DIJUN_IM_STATE_ABORTED) {
        ctx->state = DIJUN_IM_STATE_ARMED;
        ctx->last_reason_mask = DIJUN_IM_REASON_SCREEN_HOLD;
        im_set_diag(ctx->last_diag, sizeof(ctx->last_diag), "armed_waiting_screen_off");
    }

    if (screen_off_ms < req_off_ms && !ctx->manual_trigger_pending) {
        ctx->last_reason_mask = DIJUN_IM_REASON_SCREEN_HOLD;
        pthread_mutex_unlock(&ctx->mu);
        return 0;
    }

    /* All 5 gates + hold/manual satisfied: mark cycle_running atomically before unlock */
    cfg_snap = ctx->cfg;
    ops_snap = ctx->ops;
    aa_snap = ctx->aa_model;
    ctx->cycle_running = true;
    ctx->state = DIJUN_IM_STATE_RUNNING_FBO;
    ctx->manual_trigger_pending = false;
    ctx->last_reason_mask = DIJUN_IM_REASON_NONE;
    pthread_mutex_unlock(&ctx->mu);

    static const DijunImState k_stages[4] = {
        DIJUN_IM_STATE_RUNNING_FBO,
        DIJUN_IM_STATE_RUNNING_CLD,
        DIJUN_IM_STATE_RUNNING_ANTIAGING,
        DIJUN_IM_STATE_RUNNING_PREFETCH,
    };

    PrefetchAbortCtx pa = {
        .ctx = ctx,
        .cfg = &cfg_snap,
        .ops = &ops_snap,
        .last_reasons = DIJUN_IM_REASON_NONE,
    };

    uint32_t stage_reason_accum = DIJUN_IM_REASON_NONE;
    int final_rc = 0;
    int last_started_idx = -1;

    for (size_t i = 0u; i < 4u; ++i) {
        DijunImState st = k_stages[i];
        DijunImTelemetry live_tel;
        uint32_t cur_reasons = DIJUN_IM_REASON_NONE;
        uint32_t cur_gates = 0u;
        bool sample_ok = sample_live_if_enabled(&cfg_snap, &ops_snap, tel,
                                                &live_tel, &cur_gates, &cur_reasons);
        bool cancelled = atomic_load_explicit(&ctx->cancel_flag, memory_order_acquire);

        if (cancelled || !sample_ok || cur_gates != DIJUN_IM_GATE_ALL) {
            if (cancelled) {
                atomic_store_explicit(&ctx->cancel_flag, false, memory_order_release);
                cur_reasons |= DIJUN_IM_REASON_CANCELLED;
            }
            /* P2-2: roll back the last stage that actually started (i-1), not unstarted i */
            if (last_started_idx >= 0) {
                invoke_rollback(&cfg_snap, &ops_snap, k_stages[last_started_idx]);
            }
            pthread_mutex_lock(&ctx->mu);
            ctx->gate_mask = cur_gates;
            record_abort_locked(ctx, last_started_idx, ctx->mono_hwm_ms, cur_reasons,
                                cancelled ? "aborted_cancelled" : "aborted_live_gate_breach");
            pthread_mutex_unlock(&ctx->mu);
            return -ECANCELED;
        }

        pthread_mutex_lock(&ctx->mu);
        ctx->state = st;
        ctx->gate_mask = cur_gates;
        pthread_mutex_unlock(&ctx->mu);

        last_started_idx = (int)i;
        char sdiag[DIJUN_IM_DIAG_MAX];
        sdiag[0] = '\0';
        uint64_t bytes = 0u;
        int rc = run_single_stage(&pa, st, &cfg_snap, &ops_snap, &live_tel,
                                  &aa_snap, &bytes, sdiag, sizeof(sdiag));

        /* Check cancel/preempt after stage execution -> roll back active stage i */
        if (rc == -ECANCELED || atomic_load_explicit(&ctx->cancel_flag, memory_order_acquire)) {
            atomic_store_explicit(&ctx->cancel_flag, false, memory_order_release);
            invoke_rollback(&cfg_snap, &ops_snap, st);
            pthread_mutex_lock(&ctx->mu);
            record_abort_locked(ctx, (int)i, ctx->mono_hwm_ms,
                                DIJUN_IM_REASON_CANCELLED | pa.last_reasons,
                                (sdiag[0] != '\0') ? sdiag : "aborted_mid_stage");
            pthread_mutex_unlock(&ctx->mu);
            return -ECANCELED;
        }

        pthread_mutex_lock(&ctx->mu);
        int idx = stage_index(st);
        if (idx >= 0) {
            ctx->stage_stats[idx].last_rc = rc;
            ctx->stage_stats[idx].bytes_processed =
                im_sat_add_u64(ctx->stage_stats[idx].bytes_processed, bytes);
            im_set_diag(ctx->stage_stats[idx].last_diag,
                        sizeof(ctx->stage_stats[idx].last_diag), sdiag);
            if (rc == 0) {
                ctx->stage_stats[idx].runs++;
            } else if (rc == -ENOTSUP) {
                ctx->stage_stats[idx].notsup_blocks++;
                stage_reason_accum |= DIJUN_IM_REASON_UNVERIFIED_NODE;
            } else if (rc == -EDQUOT || rc == -ENOENT || rc == -EBUSY || rc == -EAGAIN) {
                /* Expected hardware/precondition skip (e.g. missing 6.18 ufscld, busy pass, unset LR list) */
                ctx->stage_stats[idx].skips++;
            } else {
                ctx->stage_stats[idx].aborts++;
                stage_reason_accum |= DIJUN_IM_REASON_STAGE_ERROR;
                if (final_rc == 0) {
                    final_rc = rc;
                }
            }
        }
        if (st == DIJUN_IM_STATE_RUNNING_ANTIAGING) {
            ctx->aa_model = aa_snap;
        }
        im_set_diag(ctx->last_diag, sizeof(ctx->last_diag), sdiag);
        pthread_mutex_unlock(&ctx->mu);
    }

    uint64_t done_cnt = 0u;
    pthread_mutex_lock(&ctx->mu);
    ctx->cycle_running = false;
    ctx->state = DIJUN_IM_STATE_COOLDOWN;
    uint64_t cd_ms = im_sat_mul_u64((uint64_t)ctx->cfg.cooldown_sec, 1000u);
    ctx->cooldown_active = (cd_ms > 0u);
    ctx->cooldown_start_ms = ctx->mono_hwm_ms;
    ctx->cooldown_dur_ms = cd_ms;
    ctx->cooldown_until_ms = im_sat_add_u64(ctx->mono_hwm_ms, cd_ms);
    if (ctx->completed_cycles < UINT64_MAX) {
        ctx->completed_cycles++;
    }
    done_cnt = ctx->completed_cycles;
    ctx->last_reason_mask = stage_reason_accum | (rolled_back ? DIJUN_IM_REASON_CLOCK_ROLLBACK : 0u);
    if (final_rc == 0 && (stage_reason_accum & DIJUN_IM_REASON_UNVERIFIED_NODE) != 0u) {
        im_set_diag(ctx->last_diag, sizeof(ctx->last_diag),
                    "cycle_done_with_notsup_unverified_nodes");
    } else if (final_rc == 0) {
        im_set_diag(ctx->last_diag, sizeof(ctx->last_diag), "cycle_completed_cooldown");
    }
    pthread_mutex_unlock(&ctx->mu);

    save_state_persisted(&cfg_snap, done_cnt, (cd_ms > 0u));
    return final_rc;
}

void dijun_im_request_cancel(DijunImCtx *ctx)
{
    if (!ctx) {
        return;
    }
    atomic_store_explicit(&ctx->cancel_flag, true, memory_order_release);
    pthread_mutex_lock(&ctx->mu);
    if (ctx->cancel_count < UINT64_MAX) {
        ctx->cancel_count++;
    }
    ctx->manual_trigger_pending = false;
    pthread_mutex_unlock(&ctx->mu);
}

int dijun_im_request_trigger(DijunImCtx *ctx)
{
    if (!ctx) {
        return -EINVAL;
    }
    pthread_mutex_lock(&ctx->mu);
    if (ctx->cycle_running) {
        pthread_mutex_unlock(&ctx->mu);
        return -EBUSY;
    }
    if (window_active(ctx->cooldown_active, ctx->cooldown_start_ms,
                      ctx->cooldown_dur_ms, ctx->cooldown_until_ms, ctx->mono_hwm_ms)) {
        pthread_mutex_unlock(&ctx->mu);
        return -EAGAIN;
    }
    if (window_active(ctx->backoff_active, ctx->backoff_start_ms,
                      ctx->backoff_dur_ms, ctx->abort_backoff_until_ms, ctx->mono_hwm_ms)) {
        pthread_mutex_unlock(&ctx->mu);
        return -EBUSY;
    }
    atomic_store_explicit(&ctx->cancel_flag, false, memory_order_release);
    ctx->manual_trigger_pending = true;
    pthread_mutex_unlock(&ctx->mu);
    return 0;
}

void dijun_im_reset_cooldown(DijunImCtx *ctx)
{
    if (!ctx) {
        return;
    }
    DijunImConfig cfg_snap;
    uint64_t done_cnt = 0u;
    pthread_mutex_lock(&ctx->mu);
    ctx->cooldown_active = false;
    ctx->cooldown_pending_anchor = false;
    ctx->cooldown_pending_rem_ms = 0u;
    ctx->cooldown_start_ms = 0u;
    ctx->cooldown_dur_ms = 0u;
    ctx->cooldown_until_ms = 0u;
    ctx->backoff_active = false;
    ctx->backoff_start_ms = 0u;
    ctx->backoff_dur_ms = 0u;
    ctx->abort_backoff_until_ms = 0u;
    if (!ctx->cycle_running &&
        (ctx->state == DIJUN_IM_STATE_COOLDOWN || ctx->state == DIJUN_IM_STATE_ABORTED)) {
        ctx->state = DIJUN_IM_STATE_IDLE;
    }
    cfg_snap = ctx->cfg;
    done_cnt = ctx->completed_cycles;
    pthread_mutex_unlock(&ctx->mu);

    save_state_persisted(&cfg_snap, done_cnt, false);
}

int dijun_im_set_min_screen_off_sec(DijunImCtx *ctx, uint32_t sec)
{
    if (!ctx || sec == 0u || sec > 86400u) {
        return -EINVAL;
    }
    pthread_mutex_lock(&ctx->mu);
    ctx->cfg.min_screen_off_sec = sec;
    pthread_mutex_unlock(&ctx->mu);
    return 0;
}

void dijun_im_get_status(DijunImCtx *ctx, DijunImStatus *out)
{
    if (!ctx || !out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    pthread_mutex_lock(&ctx->mu);
    out->abi_version = DIJUN_IM_ABI_VERSION;
    out->state = ctx->state;
    out->gate_mask = ctx->gate_mask;
    out->last_reason_mask = ctx->last_reason_mask;
    out->min_screen_off_sec = ctx->cfg.min_screen_off_sec;
    out->mono_hwm_ms = ctx->mono_hwm_ms;
    out->screen_off_elapsed_ms = ctx->screen_off_tracking
                                     ? (ctx->mono_hwm_ms - ctx->screen_off_since_ms)
                                     : 0u;
    out->cooldown_until_ms = ctx->cooldown_until_ms;
    out->abort_backoff_until_ms = ctx->abort_backoff_until_ms;
    out->completed_cycles = ctx->completed_cycles;
    out->aborted_cycles = ctx->aborted_cycles;
    out->clock_rollback_count = ctx->clock_rollback_count;
    out->cancel_count = ctx->cancel_count;
    out->manual_trigger_pending = ctx->manual_trigger_pending;
    out->recommended_charge_cap_pct = ctx->aa_model.recommended_charge_cap_pct;
    out->soh_pct = ctx->aa_model.soh_pct;
    out->cycle_count = ctx->aa_model.cycle_count;
    out->last_fbo_rc = ctx->stage_stats[0].last_rc;
    out->last_cld_rc = ctx->stage_stats[1].last_rc;
    out->last_antiaging_rc = ctx->stage_stats[2].last_rc;
    out->last_prefetch_rc = ctx->stage_stats[3].last_rc;
    out->last_prefetch_bytes = ctx->stage_stats[3].bytes_processed;
    im_set_diag(out->last_diag, sizeof(out->last_diag), ctx->last_diag);
    pthread_mutex_unlock(&ctx->mu);
}

int dijun_im_get_stage_stats(DijunImCtx *ctx, DijunImState stage,
                             DijunImStageStats *out)
{
    if (!ctx || !out) {
        return -EINVAL;
    }
    int idx = stage_index(stage);
    if (idx < 0) {
        return -EINVAL;
    }
    pthread_mutex_lock(&ctx->mu);
    *out = ctx->stage_stats[idx];
    pthread_mutex_unlock(&ctx->mu);
    return 0;
}

int im_ctx_check_peer_priv(const DijunImCtx *ctx, uid_t peer_uid, bool is_priv_cmd)
{
    if (!ctx) {
        return -EINVAL;
    }
    if (!is_priv_cmd) {
        return ctx->cfg.allow_unprivileged_status ? 0
               : ((peer_uid == 0u || peer_uid == (uid_t)ctx->cfg.privileged_uid) ? 0 : -EACCES);
    }
    if (peer_uid == 0u || peer_uid == (uid_t)ctx->cfg.privileged_uid) {
        return 0;
    }
    return -EACCES;
}

bool im_ctx_allow_unpriv_status(const DijunImCtx *ctx)
{
    if (!ctx) {
        return false;
    }
    return ctx->cfg.allow_unprivileged_status;
}
