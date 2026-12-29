/* SPDX-License-Identifier: Apache-2.0 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_idle_maint.h"
#include "idle_maint_util.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHK(cond, msg) do { \
    if (cond) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
    } \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) {
        return -1;
    }
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') {
            cnt++;
        }
    }
    closedir(d);
    return cnt;
}

static void mkdir_p(const char *path)
{
    char tmp[512];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(tmp)) {
        return;
    }
    memcpy(tmp, path, len + 1);
    for (size_t i = 1; i < len; ++i) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            (void)mkdir(tmp, 0700);
            tmp[i] = '/';
        }
    }
    (void)mkdir(tmp, 0700);
}

static void write_text(const char *path, const char *content)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
        fprintf(stderr, "write_text failed: %s errno=%d\n", path, errno);
        return;
    }
    size_t len = strlen(content);
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, content + off, len - off);
        if (n <= 0) {
            break;
        }
        off += (size_t)n;
    }
    close(fd);
}

static void write_zeros(const char *path, size_t bytes)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
        return;
    }
    char buf[4096];
    memset(buf, 'A', sizeof(buf));
    size_t left = bytes;
    while (left > 0) {
        size_t chunk = (left < sizeof(buf)) ? left : sizeof(buf);
        ssize_t n = write(fd, buf, chunk);
        if (n <= 0) {
            break;
        }
        left -= (size_t)n;
    }
    close(fd);
}

static void write_mock_nominal_sr(const char *sr)
{
    char p[512];
    (void)snprintf(p, sizeof(p), "%s/sys/class/power_supply/battery", sr); mkdir_p(p);
    (void)snprintf(p, sizeof(p), "%s/sys/class/power_supply/usb", sr); mkdir_p(p);
    (void)snprintf(p, sizeof(p), "%s/sys/class/drm/card0-DSI-1", sr); mkdir_p(p);
    (void)snprintf(p, sizeof(p), "%s/sys/class/backlight/panel0-backlight", sr); mkdir_p(p);
    (void)snprintf(p, sizeof(p), "%s/sys/class/thermal/thermal_zone0", sr); mkdir_p(p);
    (void)snprintf(p, sizeof(p), "%s/sys/class/thermal/thermal_zone1", sr); mkdir_p(p);
    (void)snprintf(p, sizeof(p), "%s/sys/devices/platform/soc/e1a40000.dwc_ufs/ufsfbo", sr); mkdir_p(p);
    (void)snprintf(p, sizeof(p), "%s/data/vendor/dijun", sr); mkdir_p(p);
    (void)snprintf(p, sizeof(p), "%s/proc", sr); mkdir_p(p);

    (void)snprintf(p, sizeof(p), "%s/sys/class/power_supply/battery/capacity", sr); write_text(p, "82\n");
    (void)snprintf(p, sizeof(p), "%s/sys/class/power_supply/battery/temp", sr); write_text(p, "315\n");
    (void)snprintf(p, sizeof(p), "%s/sys/class/power_supply/battery/present", sr); write_text(p, "1\n");
    (void)snprintf(p, sizeof(p), "%s/sys/class/power_supply/battery/cycle_count", sr); write_text(p, "345\n");
    (void)snprintf(p, sizeof(p), "%s/sys/class/power_supply/battery/charge_full", sr); write_text(p, "5795000\n");
    (void)snprintf(p, sizeof(p), "%s/sys/class/power_supply/battery/charge_full_design", sr); write_text(p, "6100000\n");
    (void)snprintf(p, sizeof(p), "%s/sys/class/power_supply/usb/online", sr); write_text(p, "1\n");
    (void)snprintf(p, sizeof(p), "%s/sys/class/drm/card0-DSI-1/enabled", sr); write_text(p, "disabled\n");
    (void)snprintf(p, sizeof(p), "%s/sys/class/backlight/panel0-backlight/actual_brightness", sr); write_text(p, "0\n");
    (void)snprintf(p, sizeof(p), "%s/sys/class/thermal/thermal_zone0/type", sr); write_text(p, "quiet_therm\n");
    (void)snprintf(p, sizeof(p), "%s/sys/class/thermal/thermal_zone0/temp", sr); write_text(p, "33200\n");
    (void)snprintf(p, sizeof(p), "%s/sys/class/thermal/thermal_zone1/type", sr); write_text(p, "soc-thermal\n");
    (void)snprintf(p, sizeof(p), "%s/sys/class/thermal/thermal_zone1/temp", sr); write_text(p, "36500\n");
    (void)snprintf(p, sizeof(p), "%s/sys/devices/platform/soc/e1a40000.dwc_ufs/ufsfbo/fbo_support", sr); write_text(p, "1\n");
    (void)snprintf(p, sizeof(p), "%s/sys/devices/platform/soc/e1a40000.dwc_ufs/ufsfbo/fbo_version", sr); write_text(p, "0200\n");
    (void)snprintf(p, sizeof(p), "%s/data/vendor/dijun/charge_policy.state", sr);
    write_text(p, "typec_lpd_active=0\ntypec_antiburn_active=0\n");
    (void)snprintf(p, sizeof(p), "%s/data/vendor/dijun/perf_daemon.status", sr);
    write_text(p, "foreground_active=0\n");
    (void)snprintf(p, sizeof(p), "%s/proc/loadavg", sr); write_text(p, "0.75 0.50 0.40 1/200 999\n");
}

static DijunImTelemetry make_nominal_tel(void)
{
    DijunImTelemetry t;
    memset(&t, 0, sizeof(t));
    t.screen_known = true;
    t.screen_on = false;
    t.charging = true;
    t.battery_present = true;
    t.typec_lpd_active = false;
    t.typec_antiburn_active = false;
    t.battery_pct = 80;
    t.batt_temp_tenth_c = 300;
    t.batt_temp_valid = true;
    t.board_temp_tenth_c = 340;
    t.board_temp_valid = true;
    t.foreground_active = false;
    t.load_x100 = 40;
    t.cycle_count = 120;
    t.cycle_count_valid = true;
    t.charge_full_mah = 5850;
    t.charge_design_mah = 6100;
    t.soh_pct = 95;
    t.fbo_supported = true;
    (void)snprintf(t.fbo_version, sizeof(t.fbo_version), "0200");
    t.ufs_frag_pct = 30;
    t.ufs_frag_valid = true;
    t.ufs_life_used_pct = 20;
    t.ufs_life_valid = true;
    return t;
}

typedef struct HookLog {
    int order[8];
    int order_len;
    int rb_fbo;
    int rb_cld;
    int rb_aa;
    int rb_pf;
    int fail_stage; /* 0=none, 1=fbo cancel, 2=cld cancel, 3=aa cancel, 4=pre-cld cancel */
    _Atomic int fbo_calls;
    _Atomic int in_fbo;
    _Atomic int overlap;
    int delay_fbo_ms;
    const char *breach_sr;
    DijunImCtx *ctx;
} HookLog;

static int hook_fbo(const DijunImConfig *cfg, const DijunImTelemetry *tel,
                    char *diag, size_t cap, void *user)
{
    (void)cfg; (void)tel;
    HookLog *h = (HookLog *)user;
    atomic_fetch_add(&h->fbo_calls, 1);
    if (atomic_fetch_add(&h->in_fbo, 1) > 0) {
        atomic_store(&h->overlap, 1);
    }
    if (h->order_len < 8) h->order[h->order_len++] = 1;
    im_set_diag(diag, cap, "hook_fbo");
    if (h->breach_sr) {
        char p[512];
        (void)snprintf(p, sizeof(p), "%s/sys/class/backlight/panel0-backlight/actual_brightness", h->breach_sr);
        write_text(p, "1024\n");
        (void)snprintf(p, sizeof(p), "%s/sys/class/drm/card0-DSI-1/enabled", h->breach_sr);
        write_text(p, "enabled\n");
        (void)snprintf(p, sizeof(p), "%s/sys/class/power_supply/usb/online", h->breach_sr);
        write_text(p, "0\n");
        (void)snprintf(p, sizeof(p), "%s/sys/class/power_supply/battery/temp", h->breach_sr);
        write_text(p, "460\n");
    }
    if (h->delay_fbo_ms > 0) {
        im_sleep_ms((uint32_t)h->delay_fbo_ms);
    }
    if (h->fail_stage == 4 && h->ctx) {
        /* P2-2: cancel set after FBO completes -> before CLD starts must roll back FBO, not CLD */
        dijun_im_request_cancel(h->ctx);
        atomic_fetch_sub(&h->in_fbo, 1);
        return 0;
    }
    if (h->fail_stage == 1 && h->ctx) {
        dijun_im_request_cancel(h->ctx);
        atomic_fetch_sub(&h->in_fbo, 1);
        return -ECANCELED;
    }
    atomic_fetch_sub(&h->in_fbo, 1);
    return 0;
}
static void hook_rb_fbo(const DijunImConfig *cfg, void *user) { (void)cfg; ((HookLog *)user)->rb_fbo++; }

static int hook_cld(const DijunImConfig *cfg, const DijunImTelemetry *tel,
                    char *diag, size_t cap, void *user)
{
    (void)cfg; (void)tel;
    HookLog *h = (HookLog *)user;
    if (h->order_len < 8) h->order[h->order_len++] = 2;
    im_set_diag(diag, cap, "hook_cld");
    if (h->fail_stage == 2 && h->ctx) {
        dijun_im_request_cancel(h->ctx);
        return -ECANCELED;
    }
    return 0;
}
static void hook_rb_cld(const DijunImConfig *cfg, void *user) { (void)cfg; ((HookLog *)user)->rb_cld++; }

static int hook_aa(const DijunImConfig *cfg, const DijunImTelemetry *tel,
                   DijunImAntiAgingModel *model, char *diag, size_t cap, void *user)
{
    (void)cfg; (void)tel;
    HookLog *h = (HookLog *)user;
    if (h->order_len < 8) h->order[h->order_len++] = 3;
    model->soh_pct = tel->soh_pct;
    model->recommended_charge_cap_pct = 90;
    im_set_diag(diag, cap, "hook_aa");
    return 0;
}
static void hook_rb_aa(const DijunImConfig *cfg, void *user) { (void)cfg; ((HookLog *)user)->rb_aa++; }

static int hook_pf(const DijunImConfig *cfg, bool (*should_abort)(void *), void *abort_ctx,
                   uint64_t *out_bytes, char *diag, size_t cap, void *user)
{
    (void)cfg;
    HookLog *h = (HookLog *)user;
    if (h->order_len < 8) h->order[h->order_len++] = 4;
    if (should_abort && should_abort(abort_ctx)) {
        return -ECANCELED;
    }
    if (out_bytes) *out_bytes = 4096u;
    im_set_diag(diag, cap, "hook_pf");
    return 0;
}
static void hook_rb_pf(const DijunImConfig *cfg, void *user) { (void)cfg; ((HookLog *)user)->rb_pf++; }

typedef struct ConcurrentStepArg {
    DijunImCtx *ctx;
    DijunImTelemetry tel;
    uint64_t ts_ms;
    int rc;
} ConcurrentStepArg;

static void *step_thread_fn(void *arg)
{
    ConcurrentStepArg *a = (ConcurrentStepArg *)arg;
    a->rc = dijun_im_step(a->ctx, &a->tel, a->ts_ms);
    return NULL;
}

static void test_fsm_and_gates(const char *work_dir)
{
    DijunImConfig cfg;
    dijun_im_config_defaults(&cfg);
    cfg.min_screen_off_sec = 60u;
    cfg.cooldown_sec = 86400u;
    cfg.abort_backoff_sec = 300u;

    HookLog hl;
    memset(&hl, 0, sizeof(hl));
    DijunImOps ops = {
        .user = &hl,
        .run_fbo = hook_fbo,
        .rollback_fbo = hook_rb_fbo,
        .run_cld = hook_cld,
        .rollback_cld = hook_rb_cld,
        .run_antiaging = hook_aa,
        .rollback_antiaging = hook_rb_aa,
        .run_prefetch = hook_pf,
        .rollback_prefetch = hook_rb_pf,
    };

    DijunImCtx *ctx = dijun_im_create(&cfg, &ops);
    CHK(ctx != NULL, "fsm create");
    hl.ctx = ctx;

    DijunImTelemetry tel = make_nominal_tel();
    DijunImStatus st;

    CHK(dijun_im_step(ctx, &tel, 1000u) == 0, "step armed start");
    dijun_im_get_status(ctx, &st);
    CHK(st.state == DIJUN_IM_STATE_ARMED && st.gate_mask == DIJUN_IM_GATE_ALL, "armed all 5 gates");

    CHK(dijun_im_step(ctx, &tel, 60999u) == 0, "step before 60s hold");
    dijun_im_get_status(ctx, &st);
    CHK(st.state == DIJUN_IM_STATE_ARMED && hl.order_len == 0, "did not run before hold");

    CHK(dijun_im_step(ctx, &tel, 61000u) == 0, "step executes full cycle");
    dijun_im_get_status(ctx, &st);
    CHK(st.state == DIJUN_IM_STATE_COOLDOWN, "entered COOLDOWN");
    CHK(hl.order_len == 4 && hl.order[0] == 1 && hl.order[1] == 2 &&
        hl.order[2] == 3 && hl.order[3] == 4, "exact stage order FBO->CLD->AA->PF");
    CHK(st.completed_cycles == 1u && st.last_prefetch_bytes == 4096u, "cycle metrics updated");

    /* P0-4 regression: CANCEL during COOLDOWN must NOT bypass 24h cooldown */
    dijun_im_request_cancel(ctx);
    CHK(dijun_im_step(ctx, &tel, 61001u) == -ECANCELED, "cancel during cooldown returns -ECANCELED");
    dijun_im_get_status(ctx, &st);
    CHK(st.state == DIJUN_IM_STATE_COOLDOWN, "state stays COOLDOWN after cancel");
    CHK(dijun_im_step(ctx, &tel, 61002u) == 0, "step right after cancel still blocked by cooldown");
    dijun_im_get_status(ctx, &st);
    CHK(st.completed_cycles == 1u && st.state == DIJUN_IM_STATE_COOLDOWN, "cancel did not bypass cooldown");

    /* 24h cooldown throttling + rollback */
    CHK(dijun_im_request_trigger(ctx) == -EAGAIN, "trigger denied during cooldown");
    CHK(dijun_im_step(ctx, &tel, 61000u + 86399999u) == 0, "cooldown holds at 24h - 1ms");
    dijun_im_get_status(ctx, &st);
    CHK(st.state == DIJUN_IM_STATE_COOLDOWN && st.completed_cycles == 1u, "no repeat in cooldown");
    CHK(dijun_im_step(ctx, &tel, 1000u) == 0, "step with clock rollback");
    dijun_im_get_status(ctx, &st);
    CHK(st.state == DIJUN_IM_STATE_COOLDOWN && st.clock_rollback_count == 1u &&
        st.mono_hwm_ms == 61000u + 86399999u, "high-watermark held on rollback");

    hl.order_len = 0;
    CHK(dijun_im_step(ctx, &tel, 61000u + 86400000u) == 0, "step after cooldown");
    dijun_im_get_status(ctx, &st);
    CHK(st.completed_cycles == 2u && hl.order_len == 4, "second cycle ran after 24h");

    /* Single-gate breach checks */
    for (int i = 0; i < 12; ++i) {
        DijunImTelemetry bad = make_nominal_tel();
        uint32_t expect_reason = 0u;
        switch (i) {
        case 0: bad.screen_on = true; expect_reason = DIJUN_IM_REASON_SCREEN_ON; break;
        case 1: bad.screen_known = false; expect_reason = DIJUN_IM_REASON_SCREEN_ON; break;
        case 2: bad.charging = false; expect_reason = DIJUN_IM_REASON_UNPLUGGED; break;
        case 3: bad.battery_present = false; expect_reason = DIJUN_IM_REASON_BATT_MISSING; break;
        case 4: bad.typec_lpd_active = true; expect_reason = DIJUN_IM_REASON_LPD_ALERT; break;
        case 5: bad.typec_antiburn_active = true; expect_reason = DIJUN_IM_REASON_ANTIBURN_ALERT; break;
        case 6: bad.battery_pct = 49; expect_reason = DIJUN_IM_REASON_LOW_SOC; break;
        case 7: bad.batt_temp_tenth_c = 381; expect_reason = DIJUN_IM_REASON_BATT_HOT; break;
        case 8: bad.board_temp_tenth_c = 421; expect_reason = DIJUN_IM_REASON_BOARD_HOT; break;
        case 9: bad.batt_temp_valid = false; expect_reason = DIJUN_IM_REASON_TEMP_UNKNOWN; break;
        case 10: bad.foreground_active = true; expect_reason = DIJUN_IM_REASON_FOREGROUND; break;
        case 11: bad.load_x100 = 151u; expect_reason = DIJUN_IM_REASON_HIGH_LOAD; break;
        }
        uint32_t r = 0u;
        uint32_t gm = dijun_im_eval_gates(&cfg, &bad, &r);
        CHK(gm != DIJUN_IM_GATE_ALL && (r & expect_reason) != 0u, "single gate breach caught");
        dijun_im_reset_cooldown(ctx);
        CHK(dijun_im_request_trigger(ctx) == 0, "trigger ok after reset");
        CHK(dijun_im_step(ctx, &bad, 200000000u + (uint64_t)i * 1000u) == 0, "step blocked");
        dijun_im_get_status(ctx, &st);
        CHK(st.state == DIJUN_IM_STATE_IDLE && st.completed_cycles == 2u, "bad gate never runs");
    }

    /* Mid-stage cancel + P0-4 CANCEL must not clear abort backoff */
    hl.order_len = 0;
    hl.fail_stage = 2;
    dijun_im_reset_cooldown(ctx);
    CHK(dijun_im_request_trigger(ctx) == 0, "trigger for mid-CLD cancel");
    CHK(dijun_im_step(ctx, &tel, 300000000u) == -ECANCELED, "mid-CLD cancel returns -ECANCELED");
    dijun_im_get_status(ctx, &st);
    CHK(st.state == DIJUN_IM_STATE_ABORTED && hl.rb_cld == 1 && hl.order_len == 2,
        "CLD rolled back and later stages skipped");
    dijun_im_request_cancel(ctx);
    CHK(dijun_im_step(ctx, &tel, 300000000u + 500u) == -ECANCELED, "cancel during backoff");
    CHK(dijun_im_step(ctx, &tel, 300000000u + 1000u) == -EBUSY, "abort backoff survives cancel");
    hl.fail_stage = 0;
    CHK(dijun_im_step(ctx, &tel, 300000000u + 300000u) == 0, "backoff elapsed");

    /* P2-2 regression: cancel set after FBO completes (before CLD) rolls back FBO, NOT CLD */
    hl.order_len = 0;
    hl.rb_fbo = 0;
    hl.rb_cld = 0;
    hl.fail_stage = 4;
    dijun_im_reset_cooldown(ctx);
    CHK(dijun_im_request_trigger(ctx) == 0, "trigger for P2-2");
    CHK(dijun_im_step(ctx, &tel, 400000000u) == -ECANCELED, "pre-CLD cancel returns -ECANCELED");
    CHK(hl.rb_fbo == 1 && hl.rb_cld == 0 && hl.order_len == 1,
        "P2-2 rolls back started FBO and never unstarted CLD");
    hl.fail_stage = 0;

    dijun_im_destroy(ctx);

    /* P0-4 regression: mid-stage live telemetry breach preempts immediately */
    {
        char sr[256];
        (void)snprintf(sr, sizeof(sr), "%s/live_breach_sr", work_dir);
        write_mock_nominal_sr(sr);
        DijunImConfig lcfg = cfg;
        (void)im_copy_bounded(lcfg.sysroot, sizeof(lcfg.sysroot), sr, sizeof(lcfg.sysroot) - 1u);
        HookLog lhl;
        memset(&lhl, 0, sizeof(lhl));
        lhl.breach_sr = sr;
        DijunImOps lops = ops;
        lops.user = &lhl;
        DijunImCtx *lctx = dijun_im_create(&lcfg, &lops);
        lhl.ctx = lctx;
        CHK(dijun_im_request_trigger(lctx) == 0, "live breach trigger");
        CHK(dijun_im_step(lctx, &tel, 500000000u) == -ECANCELED, "live breach preempted");
        dijun_im_get_status(lctx, &st);
        CHK(st.state == DIJUN_IM_STATE_ABORTED && lhl.rb_fbo == 1 && lhl.order_len == 1,
            "live breach rolled back FBO and skipped CLD/AA/PF");
        dijun_im_destroy(lctx);
    }

    /* P0-4 regression: concurrent re-entrancy & concurrent breach preemption */
    {
        DijunImConfig ccfg = cfg;
        ccfg.min_screen_off_sec = 1u;
        HookLog chl;
        memset(&chl, 0, sizeof(chl));
        chl.delay_fbo_ms = 120;
        DijunImOps cops = ops;
        cops.user = &chl;
        DijunImCtx *cctx = dijun_im_create(&ccfg, &cops);
        chl.ctx = cctx;
        CHK(dijun_im_request_trigger(cctx) == 0, "reent trigger");
        ConcurrentStepArg a1 = { .ctx = cctx, .tel = tel, .ts_ms = 600000000u, .rc = 99 };
        ConcurrentStepArg a2 = { .ctx = cctx, .tel = tel, .ts_ms = 600000010u, .rc = 99 };
        pthread_t t1, t2;
        pthread_create(&t1, NULL, step_thread_fn, &a1);
        im_sleep_ms(30u);
        pthread_create(&t2, NULL, step_thread_fn, &a2);
        pthread_join(t1, NULL);
        pthread_join(t2, NULL);
        dijun_im_get_status(cctx, &st);
        CHK(a2.rc == -EBUSY && atomic_load(&chl.fbo_calls) == 1 &&
            atomic_load(&chl.overlap) == 0 && st.completed_cycles == 1u,
            "concurrent re-entrancy blocked with zero double-run");

        /* Concurrent gate breach while FBO runs must preempt and roll back */
        dijun_im_reset_cooldown(cctx);
        chl.order_len = 0;
        chl.rb_fbo = 0;
        CHK(dijun_im_request_trigger(cctx) == 0, "concurrent breach trigger");
        ConcurrentStepArg b1 = { .ctx = cctx, .tel = tel, .ts_ms = 610000000u, .rc = 99 };
        DijunImTelemetry bad = tel;
        bad.screen_on = true;
        ConcurrentStepArg b2 = { .ctx = cctx, .tel = bad, .ts_ms = 610000010u, .rc = 99 };
        pthread_create(&t1, NULL, step_thread_fn, &b1);
        im_sleep_ms(30u);
        pthread_create(&t2, NULL, step_thread_fn, &b2);
        pthread_join(t1, NULL);
        pthread_join(t2, NULL);
        dijun_im_get_status(cctx, &st);
        CHK(b2.rc == -EBUSY && b1.rc == -ECANCELED && st.state == DIJUN_IM_STATE_ABORTED &&
            chl.rb_fbo == 1 && chl.order_len == 1,
            "concurrent gate breach preempted active cycle and rolled back");
        dijun_im_destroy(cctx);
    }

    /* P0-4 regression: UINT64_MAX saturating cooldown stays active at now_ms == UINT64_MAX */
    {
        DijunImConfig scfg = cfg;
        scfg.min_screen_off_sec = 1u;
        scfg.cooldown_sec = 86400u;
        HookLog shl;
        memset(&shl, 0, sizeof(shl));
        DijunImOps sops = ops;
        sops.user = &shl;
        DijunImCtx *sctx = dijun_im_create(&scfg, &sops);
        uint64_t near_max = UINT64_MAX - 2000u;
        CHK(dijun_im_step(sctx, &tel, near_max) == 0, "sat arm");
        CHK(dijun_im_step(sctx, &tel, near_max + 1500u) == 0, "sat run");
        dijun_im_get_status(sctx, &st);
        CHK(st.state == DIJUN_IM_STATE_COOLDOWN && st.cooldown_until_ms == UINT64_MAX,
            "cooldown saturates at UINT64_MAX");
        CHK(dijun_im_step(sctx, &tel, UINT64_MAX) == 0, "sat step at UINT64_MAX");
        dijun_im_get_status(sctx, &st);
        CHK(st.completed_cycles == 1u && st.state == DIJUN_IM_STATE_COOLDOWN,
            "saturated UINT64_MAX cooldown never bypassed");
        dijun_im_destroy(sctx);
    }

    /* P2-3 regression: state_path persists 24h cooldown across restart */
    {
        char st_file[256];
        (void)snprintf(st_file, sizeof(st_file), "%s/persisted.state", work_dir);
        DijunImConfig pcfg = cfg;
        pcfg.min_screen_off_sec = 1u;
        pcfg.cooldown_sec = 3600u;
        (void)im_copy_bounded(pcfg.state_path, sizeof(pcfg.state_path), st_file, sizeof(pcfg.state_path) - 1u);
        HookLog phl;
        memset(&phl, 0, sizeof(phl));
        DijunImOps pops = ops;
        pops.user = &phl;
        DijunImCtx *p1 = dijun_im_create(&pcfg, &pops);
        CHK(dijun_im_request_trigger(p1) == 0, "persist trigger");
        CHK(dijun_im_step(p1, &tel, 1000u) == 0, "persist run");
        dijun_im_destroy(p1);

        DijunImCtx *p2 = dijun_im_create(&pcfg, &pops);
        dijun_im_get_status(p2, &st);
        CHK(st.state == DIJUN_IM_STATE_COOLDOWN && st.completed_cycles == 1u,
            "cooldown restored across restart from state_path");
        CHK(dijun_im_step(p2, &tel, 5000u) == 0, "restarted ctx stays cooldown");
        dijun_im_get_status(p2, &st);
        CHK(st.completed_cycles == 1u, "no re-run after restart during cooldown");
        dijun_im_reset_cooldown(p2);
        dijun_im_destroy(p2);
    }
}

static void test_adapters_and_security(const char *work_dir)
{
    char sysroot[256];
    char pfroot[256];
    char outside[256];
    (void)snprintf(sysroot, sizeof(sysroot), "%s/sysroot", work_dir);
    (void)snprintf(pfroot, sizeof(pfroot), "%s/prefetch", work_dir);
    (void)snprintf(outside, sizeof(outside), "%s/outside", work_dir);
    write_mock_nominal_sr(sysroot);
    mkdir_p(pfroot);
    mkdir_p(outside);

    DijunImConfig cfg;
    dijun_im_config_defaults(&cfg);
    (void)im_copy_bounded(cfg.sysroot, sizeof(cfg.sysroot), sysroot, sizeof(cfg.sysroot) - 1u);
    (void)im_copy_bounded(cfg.prefetch_root, sizeof(cfg.prefetch_root), pfroot, sizeof(cfg.prefetch_root) - 1u);

    DijunImTelemetry tel = make_nominal_tel();
    char diag[DIJUN_IM_DIAG_MAX];

    /* Explicit unverified toggle -> -ENOTSUP Fail-Closed */
    {
        DijunImConfig ucfg = cfg;
        ucfg.fbo_trigger_node.verified_from_device = false;
        ucfg.cld_trigger_node.verified_from_device = false;
        CHK(dijun_im_adapter_run_fbo(&ucfg, &tel, diag, sizeof(diag)) == -ENOTSUP, "unverified FBO -ENOTSUP");
        CHK(strstr(diag, "fbo_verified_from_device") != NULL, "FBO diag guidance");
        CHK(dijun_im_adapter_run_cld(&ucfg, &tel, diag, sizeof(diag)) == -ENOTSUP, "unverified CLD -ENOTSUP");
    }

    /* Verified default real paths: missing nodes fail safely with -ENOENT (zero blind writes) */
    CHK(strcmp(cfg.fbo_trigger_node.path, DIJUN_IM_UFS_FBO_OP_CTRL_PATH) == 0 &&
        cfg.fbo_trigger_node.verified_from_device, "default FBO uses real fbo_operation_control");
    CHK(strcmp(cfg.cld_trigger_node.path, DIJUN_IM_UFS_CLD_TRIGGER_PATH) == 0 &&
        cfg.cld_trigger_node.verified_from_device, "default CLD uses real ufscld/cld_trigger");
    CHK(dijun_im_adapter_run_fbo(&cfg, &tel, diag, sizeof(diag)) == -ENOENT &&
        strstr(diag, "node_missing_runtime_guard") != NULL, "missing FBO node fails safely -ENOENT");
    CHK(dijun_im_adapter_run_cld(&cfg, &tel, diag, sizeof(diag)) == -ENOENT &&
        strstr(diag, "node_absent_in_618_xr_ufs") != NULL, "missing 6.18 ufscld node fails safely -ENOENT");

    /* P0-2 regression: out-of-bounds prefetch_path_count returns -EINVAL (zero ASan OOB) */
    {
        DijunImConfig *hcfg = (DijunImConfig *)malloc(sizeof(*hcfg));
        CHK(hcfg != NULL, "alloc heap cfg");
        dijun_im_config_defaults(hcfg);
        (void)im_copy_bounded(hcfg->prefetch_root, sizeof(hcfg->prefetch_root), pfroot, sizeof(hcfg->prefetch_root) - 1u);
        uint64_t oob_b = 0u;
        hcfg->prefetch_path_count = DIJUN_IM_MAX_PREFETCH_PATHS + 1u;
        CHK(dijun_im_adapter_run_prefetch(hcfg, NULL, NULL, &oob_b, diag, sizeof(diag)) == -EINVAL,
            "P0-2 prefetch_path_count=17 returns -EINVAL");
        hcfg->prefetch_path_count = UINT32_MAX;
        CHK(dijun_im_adapter_run_prefetch(hcfg, NULL, NULL, &oob_b, diag, sizeof(diag)) == -EINVAL,
            "P0-2 prefetch_path_count=UINT32_MAX returns -EINVAL");
        free(hcfg);
    }

    /* Anti-aging modeling read-only tiers */
    DijunImAntiAgingModel aa;
    memset(&aa, 0, sizeof(aa));
    tel.soh_pct = 96; tel.cycle_count = 50;
    CHK(dijun_im_adapter_run_antiaging(&cfg, &tel, &aa, diag, sizeof(diag)) == 0 && aa.recommended_charge_cap_pct == 100, "aa 100");
    tel.soh_pct = 91; tel.cycle_count = 310;
    CHK(dijun_im_adapter_run_antiaging(&cfg, &tel, &aa, diag, sizeof(diag)) == 0 && aa.recommended_charge_cap_pct == 90, "aa 90");
    tel.soh_pct = 84; tel.cycle_count = 620;
    CHK(dijun_im_adapter_run_antiaging(&cfg, &tel, &aa, diag, sizeof(diag)) == 0 && aa.recommended_charge_cap_pct == 85, "aa 85");
    tel.soh_pct = 78; tel.cycle_count = 1050;
    CHK(dijun_im_adapter_run_antiaging(&cfg, &tel, &aa, diag, sizeof(diag)) == 0 && aa.recommended_charge_cap_pct == 80, "aa 80");
    cfg.enable_antiaging_hw_trigger = true;
    CHK(dijun_im_adapter_run_antiaging(&cfg, &tel, &aa, diag, sizeof(diag)) == -ENOTSUP, "aa hw unverified -ENOTSUP");
    cfg.enable_antiaging_hw_trigger = false;

    /* Real XRING O1 / OS4 sysfs fixture: FBO + fbo_prog_state + fbo_get_lr_frag_level + CLD + cld_operation_status */
    char fbo_trig[512], fbo_prog[512], fbo_frag[512], cld_dir[512], cld_trig[512], cld_stat[512];
    (void)snprintf(cld_dir, sizeof(cld_dir), "%s/sys/devices/platform/soc/e1a40000.dwc_ufs/ufscld", sysroot);
    mkdir_p(cld_dir);
    (void)snprintf(fbo_trig, sizeof(fbo_trig), "%s%s", sysroot, DIJUN_IM_UFS_FBO_OP_CTRL_PATH);
    (void)snprintf(fbo_prog, sizeof(fbo_prog), "%s%s", sysroot, DIJUN_IM_UFS_FBO_PROG_STATE_PATH);
    (void)snprintf(fbo_frag, sizeof(fbo_frag), "%s%s", sysroot, DIJUN_IM_UFS_FBO_FRAG_PATH);
    (void)snprintf(cld_trig, sizeof(cld_trig), "%s%s", sysroot, DIJUN_IM_UFS_CLD_TRIGGER_PATH);
    (void)snprintf(cld_stat, sizeof(cld_stat), "%s%s", sysroot, DIJUN_IM_UFS_CLD_OP_STATUS_PATH);
    write_text(fbo_trig, "0\n");
    write_text(fbo_prog, "0\n");
    write_text(fbo_frag, "0x0000 0x01\n");
    write_text(cld_trig, "0\n");
    write_text(cld_stat, "2\n");

    tel.ufs_life_valid = true; tel.ufs_life_used_pct = 90;
    CHK(dijun_im_adapter_run_fbo(&cfg, &tel, diag, sizeof(diag)) == -EDQUOT, "FBO skips worn UFS");
    CHK(dijun_im_adapter_run_cld(&cfg, &tel, diag, sizeof(diag)) == -EDQUOT, "CLD skips worn UFS");
    tel.ufs_life_used_pct = 20; tel.ufs_frag_valid = true; tel.ufs_frag_pct = 5;
    CHK(dijun_im_adapter_run_fbo(&cfg, &tel, diag, sizeof(diag)) == 0 && strstr(diag, "frag_below") != NULL, "FBO low frag skip");
    tel.ufs_frag_pct = 40;

    /* P0-3 + P1-8 Fail-Closed runtime state & permission & fbo_send_lr_list readiness guards */
    int64_t val = -1;
    /* Busy states 1 (analysis running) and 3 (opt running) refuse write */
    write_text(fbo_prog, "1\n");
    CHK(dijun_im_adapter_run_fbo(&cfg, &tel, diag, sizeof(diag)) == -EBUSY, "FBO busy prog_state=1 refuses write");
    write_text(fbo_prog, "3\n");
    CHK(dijun_im_adapter_run_fbo(&cfg, &tel, diag, sizeof(diag)) == -EBUSY, "FBO busy prog_state=3 refuses write");
    /* Illegal / non-numeric / unreadable / missing fbo_prog_state MUST Fail-Closed */
    write_text(fbo_prog, "85\n"); /* 0x55 illegal */
    CHK(dijun_im_adapter_run_fbo(&cfg, &tel, diag, sizeof(diag)) == -EPROTO, "FBO illegal prog_state=85 refuses write");
    write_text(fbo_prog, "abc\n");
    CHK(dijun_im_adapter_run_fbo(&cfg, &tel, diag, sizeof(diag)) == -EPROTO, "FBO non-numeric prog_state fails closed");
    if (geteuid() != 0) {
        CHK(chmod(fbo_prog, 0000) == 0, "chmod 0000 fbo_prog");
        CHK(dijun_im_adapter_run_fbo(&cfg, &tel, diag, sizeof(diag)) == -EACCES, "FBO unreadable prog_state fails closed");
        CHK(chmod(fbo_prog, 0644) == 0, "restore fbo_prog mode");
    }
    CHK(unlink(fbo_prog) == 0, "remove fbo_prog temporarily");
    CHK(dijun_im_adapter_run_fbo(&cfg, &tel, diag, sizeof(diag)) == -EPROTO, "FBO missing prog_state fails closed");
    write_text(fbo_prog, "0\n");
    CHK(im_read_first_line_i64(fbo_trig, &val) == 0 && val == 0, "FBO trigger untouched across all state failures");

    /* Unwritable 0444 trigger refuses cleanly with -EACCES (0200 owner contract check) */
    if (geteuid() != 0) {
        CHK(chmod(fbo_trig, 0444) == 0, "chmod 0444 fbo_trig");
        CHK(dijun_im_adapter_run_fbo(&cfg, &tel, diag, sizeof(diag)) == -EACCES &&
            strstr(diag, "owner_0200") != NULL, "FBO unwritable trigger fails closed -EACCES");
        CHK(chmod(fbo_trig, 0644) == 0, "restore fbo_trig mode");
    }

    /* Missing / empty fbo_get_lr_frag_level (LR list not sent) skips with -EAGAIN without writing */
    CHK(unlink(fbo_frag) == 0, "remove fbo_frag temporarily");
    CHK(dijun_im_adapter_run_fbo(&cfg, &tel, diag, sizeof(diag)) == -EAGAIN &&
        strstr(diag, "fbo_send_lr_list") != NULL, "FBO requires prepared LR list before trigger");
    CHK(im_read_first_line_i64(fbo_trig, &val) == 0 && val == 0, "FBO trigger untouched without LR list");
    write_text(fbo_frag, "   \n");
    CHK(dijun_im_adapter_run_fbo(&cfg, &tel, diag, sizeof(diag)) == -EAGAIN, "FBO empty LR frag skips -EAGAIN");
    write_text(fbo_frag, "0x0000 0x01\n");

    /* Idle & completion states 0, 2, 4, 0xFF all permit FBO trigger + rollback */
    const char *idle_states[] = { "0\n", "2\n", "4\n", "255\n" };
    for (size_t si = 0; si < sizeof(idle_states) / sizeof(idle_states[0]); ++si) {
        write_text(fbo_prog, idle_states[si]);
        CHK(dijun_im_adapter_run_fbo(&cfg, &tel, diag, sizeof(diag)) == 0, "FBO write ok on idle/done state");
        CHK(im_read_first_line_i64(fbo_trig, &val) == 0 && val == 1, "FBO wrote 1");
        dijun_im_adapter_rollback_fbo(&cfg);
        CHK(im_read_first_line_i64(fbo_trig, &val) == 0 && val == 0, "FBO rollback 0");
    }

    /* CLD Fail-Closed status matrix: 0=-ENOTSUP, 1=-EBUSY, 4=-EPROTO, 9/abc/unreadable/missing=-EPROTO/-EACCES; 2/3=OK */
    write_text(cld_stat, "0\n");
    CHK(dijun_im_adapter_run_cld(&cfg, &tel, diag, sizeof(diag)) == -ENOTSUP, "CLD status=0 not supported");
    write_text(cld_stat, "1\n");
    CHK(dijun_im_adapter_run_cld(&cfg, &tel, diag, sizeof(diag)) == -EBUSY, "CLD status=1 busy refuses write");
    write_text(cld_stat, "4\n");
    CHK(dijun_im_adapter_run_cld(&cfg, &tel, diag, sizeof(diag)) == -EPROTO, "CLD status=4 fatal err fails closed");
    write_text(cld_stat, "9\n");
    CHK(dijun_im_adapter_run_cld(&cfg, &tel, diag, sizeof(diag)) == -EPROTO, "CLD out-of-range fails closed");
    write_text(cld_stat, "xyz\n");
    CHK(dijun_im_adapter_run_cld(&cfg, &tel, diag, sizeof(diag)) == -EPROTO, "CLD non-numeric fails closed");
    if (geteuid() != 0) {
        CHK(chmod(cld_stat, 0000) == 0, "chmod 0000 cld_stat");
        CHK(dijun_im_adapter_run_cld(&cfg, &tel, diag, sizeof(diag)) == -EACCES, "CLD unreadable fails closed");
        CHK(chmod(cld_stat, 0644) == 0, "restore cld_stat mode");
    }
    CHK(unlink(cld_stat) == 0, "remove cld_stat temporarily");
    CHK(dijun_im_adapter_run_cld(&cfg, &tel, diag, sizeof(diag)) == -EPROTO, "CLD missing status fails closed");
    CHK(im_read_first_line_i64(cld_trig, &val) == 0 && val == 0, "CLD trigger untouched on all status failures");
    const char *cld_ok_states[] = { "2\n", "3\n" };
    for (size_t ci = 0; ci < sizeof(cld_ok_states) / sizeof(cld_ok_states[0]); ++ci) {
        write_text(cld_stat, cld_ok_states[ci]);
        CHK(dijun_im_adapter_run_cld(&cfg, &tel, diag, sizeof(diag)) == 0, "CLD write ok on DONE/ABORTED");
        CHK(im_read_first_line_i64(cld_trig, &val) == 0 && val == 1, "CLD wrote 1");
        dijun_im_adapter_rollback_cld(&cfg);
        CHK(im_read_first_line_i64(cld_trig, &val) == 0 && val == 0, "CLD rollback 0");
    }

    /* P0-2 FSM regression: built-in adapters with FBO present & ufscld absent -> FBO runs, CLD skipped (not aborted!) */
    {
        char fsm_sr[256];
        (void)snprintf(fsm_sr, sizeof(fsm_sr), "%s/fsm_b12_sr", work_dir);
        write_mock_nominal_sr(fsm_sr);
        char ff_t[512], ff_p[512], ff_g[512];
        (void)snprintf(ff_t, sizeof(ff_t), "%s%s", fsm_sr, DIJUN_IM_UFS_FBO_OP_CTRL_PATH);
        (void)snprintf(ff_p, sizeof(ff_p), "%s%s", fsm_sr, DIJUN_IM_UFS_FBO_PROG_STATE_PATH);
        (void)snprintf(ff_g, sizeof(ff_g), "%s%s", fsm_sr, DIJUN_IM_UFS_FBO_FRAG_PATH);
        write_text(ff_t, "0\n");
        write_text(ff_p, "0\n");
        write_text(ff_g, "0x0000 0x01\n");
        DijunImConfig fcfg;
        dijun_im_config_defaults(&fcfg);
        fcfg.min_screen_off_sec = 1u;
        fcfg.enable_prefetch = false;
        (void)im_copy_bounded(fcfg.sysroot, sizeof(fcfg.sysroot), fsm_sr, sizeof(fcfg.sysroot) - 1u);
        (void)snprintf(fcfg.state_path, sizeof(fcfg.state_path), "%s/fsm_b12.state", work_dir);
        DijunImCtx *fctx = dijun_im_create(&fcfg, NULL);
        CHK(fctx != NULL, "fsm_b12 create");
        CHK(dijun_im_request_trigger(fctx) == 0, "fsm_b12 trigger");
        CHK(dijun_im_step(fctx, &tel, 50000u) == 0, "fsm_b12 step returns 0 despite -ENOENT ufscld");
        DijunImStatus fst;
        dijun_im_get_status(fctx, &fst);
        DijunImStageStats fbo_st, cld_st_s;
        CHK(dijun_im_get_stage_stats(fctx, DIJUN_IM_STATE_RUNNING_FBO, &fbo_st) == 0 &&
            dijun_im_get_stage_stats(fctx, DIJUN_IM_STATE_RUNNING_CLD, &cld_st_s) == 0, "fsm_b12 stats");
        CHK(fst.state == DIJUN_IM_STATE_COOLDOWN && fst.completed_cycles == 1u &&
            (fst.last_reason_mask & DIJUN_IM_REASON_STAGE_ERROR) == 0u &&
            fst.last_fbo_rc == 0 && fbo_st.runs == 1u && fbo_st.aborts == 0u &&
            fst.last_cld_rc == -ENOENT && cld_st_s.skips == 1u && cld_st_s.aborts == 0u,
            "P0-2 FSM records CLD -ENOENT as skip, zero STAGE_ERROR, FBO executed");
        CHK(im_read_first_line_i64(ff_t, &val) == 0 && val == 1, "P0-2 FBO trigger written 1");
        dijun_im_destroy(fctx);
    }

    /* Prefetch budget + P0-3 hostile paths (//, ., .., symlink, intermediate symlink, /proc/self/fd) */
    char sub[512], f1[512], f2[512], sym_leaf[512], sym_dir[512], fifo_p[512];
    (void)snprintf(sub, sizeof(sub), "%s/app1", pfroot); mkdir_p(sub);
    (void)snprintf(f1, sizeof(f1), "%s/app1/a.bin", pfroot);
    (void)snprintf(f2, sizeof(f2), "%s/app1/b.bin", pfroot);
    (void)snprintf(sym_leaf, sizeof(sym_leaf), "%s/app1/link.bin", pfroot);
    (void)snprintf(sym_dir, sizeof(sym_dir), "%s/symdir", pfroot);
    (void)snprintf(fifo_p, sizeof(fifo_p), "%s/app1/pipe", pfroot);
    write_zeros(f1, 150000u);
    write_zeros(f2, 150000u);
    (void)unlink(sym_leaf); (void)symlink(f1, sym_leaf);
    (void)unlink(sym_dir);  (void)symlink(sub, sym_dir);
    (void)unlink(fifo_p);   (void)mkfifo(fifo_p, 0600);

    cfg.prefetch_max_file_bytes = 100000u;
    cfg.prefetch_max_bytes = 140000u;
    cfg.prefetch_path_count = 2u;
    (void)im_copy_bounded(cfg.prefetch_paths[0], sizeof(cfg.prefetch_paths[0]), "app1/a.bin", 20u);
    (void)im_copy_bounded(cfg.prefetch_paths[1], sizeof(cfg.prefetch_paths[1]), "app1/b.bin", 20u);
    uint64_t pf_bytes = 0u;
    CHK(dijun_im_adapter_run_prefetch(&cfg, NULL, NULL, &pf_bytes, diag, sizeof(diag)) == 0 && pf_bytes == 140000u,
        "prefetch budget cap");

    const char *bad_pf[] = {
        "../secret", "/etc/passwd", "app1/link.bin", "symdir/a.bin",
        "app1", "app1/pipe", "app1/a\nb", "app1//a.bin", "app1/./a.bin",
    };
    int exp_pf[] = { -EINVAL, -EINVAL, -ELOOP, -ELOOP, -EISDIR, -EINVAL, -EINVAL, -EINVAL, -EINVAL };
    for (size_t i = 0; i < sizeof(bad_pf) / sizeof(bad_pf[0]); ++i) {
        cfg.prefetch_path_count = 1u;
        (void)im_copy_bounded(cfg.prefetch_paths[0], sizeof(cfg.prefetch_paths[0]), bad_pf[i], 64u);
        int rc = dijun_im_adapter_run_prefetch(&cfg, NULL, NULL, &pf_bytes, diag, sizeof(diag));
        CHK(rc == exp_pf[i], "prefetch rejects hostile path");
    }

    /* P0-3 regression: intermediate symlink & /proc/self/fd across config, FBO write, prefetch_root, UDS */
    char out_sub[512], out_cfg[512], out_vic[512], out_sec[512];
    (void)snprintf(out_sub, sizeof(out_sub), "%s/sub", outside); mkdir_p(out_sub);
    (void)snprintf(out_cfg, sizeof(out_cfg), "%s/sub/c.para", outside); write_text(out_cfg, "min_screen_off_sec=77\n");
    (void)snprintf(out_vic, sizeof(out_vic), "%s/sub/vic", outside); write_text(out_vic, "0\n");
    (void)snprintf(out_sec, sizeof(out_sec), "%s/sub/sec.bin", outside); write_text(out_sec, "SECRET_DATA_1234567");
    char sym_mid[512];
    (void)snprintf(sym_mid, sizeof(sym_mid), "%s/sym_mid", work_dir);
    (void)unlink(sym_mid);
    CHK(symlink(outside, sym_mid) == 0, "create sym_mid");

    char via_sym[512], err[128];
    DijunImConfig tmpc; dijun_im_config_defaults(&tmpc);
    (void)snprintf(via_sym, sizeof(via_sym), "%s/sub/c.para", sym_mid);
    CHK(dijun_im_config_load_file(via_sym, &tmpc, err, sizeof(err)) == -ELOOP, "P0-3 config load blocks mid symlink");
    (void)snprintf(via_sym, sizeof(via_sym), "%s/sub/vic", sym_mid);
    CHK(im_write_node_exact(via_sym, "1\n", 2u) == -ELOOP, "P0-3 write blocks mid symlink");
    CHK(im_read_first_line_i64(via_sym, &val) == -ENOENT || im_read_first_line_i64(out_vic, &val) == 0, "check vic");
    CHK(im_read_first_line_i64(out_vic, &val) == 0 && val == 0, "victim untouched");

    (void)snprintf(via_sym, sizeof(via_sym), "%s/sub", sym_mid);
    (void)im_copy_bounded(tmpc.prefetch_root, sizeof(tmpc.prefetch_root), via_sym, sizeof(tmpc.prefetch_root) - 1u);
    tmpc.prefetch_path_count = 1u;
    (void)im_copy_bounded(tmpc.prefetch_paths[0], sizeof(tmpc.prefetch_paths[0]), "sec.bin", 16u);
    CHK(dijun_im_adapter_run_prefetch(&tmpc, NULL, NULL, &pf_bytes, diag, sizeof(diag)) == -ELOOP,
        "P0-3 prefetch_root blocks mid symlink");

    DijunImConfig ucfg;
    dijun_im_config_defaults(&ucfg);
    DijunImCtx *uctx = dijun_im_create(&ucfg, NULL);
    CHK(uctx != NULL, "create uctx ok");
    int uerr = 0;
    char sock_sym[104];
    (void)snprintf(sock_sym, sizeof(sock_sym), "%s/sub/x.sock", sym_mid);
    CHK(dijun_im_uds_server_open(sock_sym, uctx, &uerr) == NULL && uerr == -ELOOP,
        "P0-3 UDS open blocks mid symlink");

    int out_dfd = open(outside, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    CHK(out_dfd >= 0, "open outside dirfd");
    if (out_dfd >= 0) {
        char pfd[512];
        (void)snprintf(pfd, sizeof(pfd), "/proc/self/fd/%d/sub/c.para", out_dfd);
        CHK(dijun_im_config_load_file(pfd, &tmpc, err, sizeof(err)) == -EINVAL, "P0-3 config blocks /proc/self/fd");
        (void)snprintf(pfd, sizeof(pfd), "/proc/self/fd/%d/sub/vic", out_dfd);
        int wrc = im_write_node_exact(pfd, "1\n", 2u);
        CHK(wrc == -EINVAL || wrc == -EACCES, "P0-3 write blocks /proc/self/fd");
        (void)snprintf(pfd, sizeof(pfd), "/proc/self/fd/%d/sub", out_dfd);
        (void)im_copy_bounded(tmpc.prefetch_root, sizeof(tmpc.prefetch_root), pfd, sizeof(tmpc.prefetch_root) - 1u);
        CHK(dijun_im_adapter_run_prefetch(&tmpc, NULL, NULL, &pf_bytes, diag, sizeof(diag)) == -EINVAL,
            "P0-3 prefetch_root blocks /proc/self/fd");
        (void)snprintf(pfd, sizeof(pfd), "/proc/self/fd/%d/sub/x.sock", out_dfd);
        CHK(dijun_im_uds_server_open(pfd, uctx, &uerr) == NULL && uerr == -EINVAL,
            "P0-3 UDS open blocks /proc/self/fd");
        close(out_dfd);
    }
    dijun_im_destroy(uctx);

    /* Leaf open type checks */
    int fd = -1;
    CHK(im_open_reg_leaf_ro(sub, &fd) == -EISDIR && fd == -1, "dir -> -EISDIR");
    CHK(im_open_reg_leaf_ro(fifo_p, &fd) == -EINVAL && fd == -1, "fifo -> -EINVAL");
    CHK(im_open_reg_leaf_ro(sym_leaf, &fd) == -ELOOP && fd == -1, "symlink -> -ELOOP");

    /* P0-3 double-slash check */
    CHK(im_validate_safe_path("//etc/passwd", 64u, true) == -EINVAL, "double slash abs rejected");
    CHK(im_validate_safe_path("app1//a.bin", 64u, false) == -EINVAL, "double slash rel rejected");
    CHK(im_validate_socket_path("/var//im.sock") == -EINVAL, "double slash sock rejected");

    /* Telemetry sampling + P1-1 Fail-Closed tests */
    DijunImTelemetry sample;
    CHK(dijun_im_sample_telemetry(&cfg, &sample, diag, sizeof(diag)) == 0, "sample ok");
    CHK(sample.battery_pct == 82 && sample.batt_temp_tenth_c == 315 && sample.charging &&
        sample.screen_known && !sample.screen_on && sample.board_temp_tenth_c == 365 &&
        sample.load_x100 == 75 && sample.cycle_count == 345 && sample.soh_pct == 95 &&
        sample.fbo_supported && strcmp(sample.fbo_version, "0200") == 0, "nominal telemetry ok");

    char p[512];
    (void)snprintf(p, sizeof(p), "%s/data/vendor/dijun/charge_policy.state", sysroot);
    write_text(p, "typec_lpd_active=NOTNUM\n");
    CHK(dijun_im_sample_telemetry(&cfg, &sample, diag, sizeof(diag)) == 0 && sample.typec_lpd_active,
        "corrupt charge_policy fails closed");
    write_text(p, "typec_lpd_active=0\ntypec_antiburn_active=0\n");

    (void)snprintf(p, sizeof(p), "%s/sys/class/drm/card0-DSI-1/enabled", sysroot);
    write_text(p, "connected\n");
    (void)snprintf(p, sizeof(p), "%s/sys/class/backlight/panel0-backlight/actual_brightness", sysroot);
    write_text(p, "2048\n");
    CHK(dijun_im_sample_telemetry(&cfg, &sample, diag, sizeof(diag)) == 0 && sample.screen_on,
        "P1-1 DRM connected with backlight=2048 stays screen_on=true");

    (void)snprintf(p, sizeof(p), "%s/data/vendor/dijun/perf_daemon.status", sysroot);
    write_text(p, "foreground_active=GARBAGE\n");
    (void)snprintf(p, sizeof(p), "%s/proc/loadavg", sysroot);
    write_text(p, "999999999999999999999999999999.99 0.0 0.0 1/1 1\n");
    CHK(dijun_im_sample_telemetry(&cfg, &sample, diag, sizeof(diag)) == 0 &&
        sample.foreground_active && sample.load_x100 == UINT32_MAX,
        "P1-1 corrupt perf status & loadavg overflow fail closed");
}

static void test_config_adversarial(const char *work_dir)
{
    DijunImConfig cfg;
    dijun_im_config_defaults(&cfg);
    char err[128];

    const char *good = "min_screen_off_sec=120\nmin_battery_pct=60\n# comment\nenable_fbo=1\n";
    CHK(dijun_im_config_parse_buf(good, strlen(good), &cfg, err, sizeof(err)) == 0 &&
        cfg.min_screen_off_sec == 120u && cfg.min_battery_pct == 60, "valid config parse");

    CHK(dijun_im_config_parse_buf("min_screen_off_sec=120\r\n", 24u, &cfg, err, sizeof(err)) == -EINVAL, "reject CR");
    const char *bad_nul = "min_battery_pct=60\0junk";
    CHK(dijun_im_config_parse_buf(bad_nul, 23u, &cfg, err, sizeof(err)) == -EINVAL, "reject NUL");
    CHK(dijun_im_config_parse_buf("bogus_key=1\n", 12u, &cfg, err, sizeof(err)) == -EINVAL, "reject unknown");
    CHK(dijun_im_config_parse_buf("min_screen_off_sec=99999999999999999999999999\n", 46u, &cfg, err, sizeof(err)) == -EINVAL, "reject overflow");
    CHK(dijun_im_config_parse_buf("fbo_trigger_path=/sys/../etc/passwd\n", 36u, &cfg, err, sizeof(err)) == -EINVAL, "reject dotdot");
    const char *bad_fbo_empty = "fbo_trigger_path=\nfbo_verified_from_device=1\n";
    CHK(dijun_im_config_parse_buf(bad_fbo_empty, strlen(bad_fbo_empty), &cfg, err, sizeof(err)) == -EINVAL, "reject verified empty");

    /* P1-2 / P3-RE regression: block forbidden perf/thermal/charger & non-allowlisted UFS attrs */
    const char *bad_fbo_cpu = "fbo_trigger_path=/sys/devices/system/cpu/cpu0/cpufreq/scaling_max_freq\nfbo_verified_from_device=1\n";
    CHK(dijun_im_config_parse_buf(bad_fbo_cpu, strlen(bad_fbo_cpu), &cfg, err, sizeof(err)) == -EACCES,
        "P1-2 reject cpufreq trigger path");
    const char *bad_fbo_ah8 = "fbo_trigger_path=/sys/devices/platform/soc/e1a40000.dwc_ufs/ufsfbo/auto_hibern8_enable\nfbo_verified_from_device=1\n";
    CHK(dijun_im_config_parse_buf(bad_fbo_ah8, strlen(bad_fbo_ah8), &cfg, err, sizeof(err)) == -EACCES,
        "P3-RE reject UFS auto_hibern8_enable write");
    const char *bad_fbo_bs = "fbo_trigger_path=/sys/devices/platform/soc/e1a40000.dwc_ufs/ufsfbo/block_suspend\nfbo_verified_from_device=1\n";
    CHK(dijun_im_config_parse_buf(bad_fbo_bs, strlen(bad_fbo_bs), &cfg, err, sizeof(err)) == -EACCES,
        "P3-RE reject UFS block_suspend write");
    const char *bad_cld_cool = "cld_trigger_path=/sys/class/thermal/cooling_device0/cur_state\ncld_verified_from_device=1\n";
    CHK(dijun_im_config_parse_buf(bad_cld_cool, strlen(bad_cld_cool), &cfg, err, sizeof(err)) == -EACCES,
        "P1-2 reject cooling_device trigger path");
    const char *bad_aa_ps = "antiaging_trigger_path=/sys/class/power_supply/battery/input_suspend\nantiaging_verified_from_device=1\n";
    CHK(dijun_im_config_parse_buf(bad_aa_ps, strlen(bad_aa_ps), &cfg, err, sizeof(err)) == -EACCES,
        "P1-2 reject power_supply trigger path");
    const char *bad_aa_xmp = "antiaging_trigger_path=/sys/devices/virtual/xm_power/charger/limit\nantiaging_verified_from_device=1\n";
    CHK(dijun_im_config_parse_buf(bad_aa_xmp, strlen(bad_aa_xmp), &cfg, err, sizeof(err)) == -EACCES,
        "P3-RE reject xm_power trigger path");

    char long_line[DIJUN_IM_MAX_CONFIG_LINE + 32u];
    memset(long_line, 'x', sizeof(long_line) - 1u);
    memcpy(long_line, "sysroot=/", 9u);
    long_line[sizeof(long_line) - 1u] = '\n';
    CHK(dijun_im_config_parse_buf(long_line, sizeof(long_line), &cfg, err, sizeof(err)) == -E2BIG, "reject overlong line");

    char big_path[256];
    (void)snprintf(big_path, sizeof(big_path), "%s/big.para", work_dir);
    write_zeros(big_path, DIJUN_IM_MAX_CONFIG_BYTES + 16u);
    CHK(dijun_im_config_load_file(big_path, &cfg, err, sizeof(err)) == -EFBIG, "reject oversized config");
}

typedef struct UdsSrvArg {
    DijunImUdsServer *srv;
    int reqs;
} UdsSrvArg;

static void *uds_srv_thread(void *arg)
{
    UdsSrvArg *a = (UdsSrvArg *)arg;
    int handled = 0;
    while (handled < a->reqs) {
        int rc = dijun_im_uds_server_serve_one(a->srv, 1000);
        if (rc == -ECANCELED) {
            break;
        }
        if (rc > 0) {
            handled += rc;
        }
    }
    return NULL;
}

static int raw_uds_exchange(const char *sock_path, const char *raw, size_t len,
                            char *resp, size_t resp_cap)
{
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, sock_path, sizeof(addr.sun_path) - 1u);
    if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    if (send(fd, raw, len, MSG_NOSIGNAL) < 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    ssize_t n = recv(fd, resp, resp_cap - 1u, 0);
    close(fd);
    if (n < 0) return -errno;
    resp[n] = '\0';
    return (int)n;
}

static void test_uds_peercred_and_framing(const char *work_dir)
{
    char sock[104];
    int sn = snprintf(sock, sizeof(sock), "%s/im_unpriv.sock", work_dir);
    CHK(sn > 0 && sn < (int)sizeof(sock), "sock path fits");

    /* 1) Unauthorized UID + P1-3 socket mode 0666 when allow_unprivileged_status=true */
    DijunImConfig cfg;
    dijun_im_config_defaults(&cfg);
    cfg.privileged_uid = (uint32_t)(getuid() + 1u);
    cfg.allow_unprivileged_status = true;
    DijunImCtx *ctx = dijun_im_create(&cfg, NULL);
    int uerr = 0;
    DijunImUdsServer *srv = dijun_im_uds_server_open(sock, ctx, &uerr);
    CHK(srv != NULL && uerr == 0, "uds server open unpriv");
    struct stat sst;
    CHK(lstat(sock, &sst) == 0 && (sst.st_mode & 0777) == 0666, "allow_unpriv=true -> 0666");

    UdsSrvArg sa = { .srv = srv, .reqs = 10 };
    pthread_t th;
    CHK(pthread_create(&th, NULL, uds_srv_thread, &sa) == 0, "spawn uds thread");

    char resp[DIJUN_IM_UDS_MAX_RESP];
    CHK(dijun_im_uds_client_request(sock, "PING", 1000u, resp, sizeof(resp)) == 0 && strstr(resp, "OK PONG") == resp, "unpriv PING ok");
    CHK(dijun_im_uds_client_request(sock, "STATUS", 1000u, resp, sizeof(resp)) == 0 && strstr(resp, "OK state=") == resp, "unpriv STATUS ok");
    CHK(dijun_im_uds_client_request(sock, "TRIGGER", 1000u, resp, sizeof(resp)) == 0 && strstr(resp, "ERR -13 EACCES") == resp, "unpriv TRIGGER -EACCES");
    CHK(dijun_im_uds_client_request(sock, "CANCEL", 1000u, resp, sizeof(resp)) == 0 && strstr(resp, "ERR -13 EACCES") == resp, "unpriv CANCEL -EACCES");
    CHK(dijun_im_uds_client_request(sock, "RESET_COOLDOWN", 1000u, resp, sizeof(resp)) == 0 && strstr(resp, "ERR -13 EACCES") == resp, "unpriv RESET -EACCES");
    CHK(dijun_im_uds_client_request(sock, "SET_SCREEN_OFF_SEC 30", 1000u, resp, sizeof(resp)) == 0 && strstr(resp, "ERR -13 EACCES") == resp, "unpriv SET -EACCES");

    char huge[600];
    memset(huge, 'A', sizeof(huge) - 1u);
    huge[sizeof(huge) - 1u] = '\n';
    CHK(raw_uds_exchange(sock, huge, sizeof(huge), resp, sizeof(resp)) > 0 && strstr(resp, "ERR ") == resp, "oversized rejected");
    CHK(raw_uds_exchange(sock, "PING\r\n", 6u, resp, sizeof(resp)) > 0 && strstr(resp, "ERR ") == resp, "CRLF rejected");
    CHK(raw_uds_exchange(sock, "PING\nPING\n", 10u, resp, sizeof(resp)) > 0 && strstr(resp, "ERR ") == resp, "pipelined rejected");
    CHK(raw_uds_exchange(sock, "PI\0G\n", 5u, resp, sizeof(resp)) > 0 && strstr(resp, "ERR ") == resp, "NUL rejected");

    pthread_join(th, NULL);
    dijun_im_uds_server_close(srv);
    dijun_im_destroy(ctx);

    /* 2) P1-3 strict mode: allow_unprivileged_status=false -> socket 0600 */
    cfg.privileged_uid = (uint32_t)getuid();
    cfg.allow_unprivileged_status = false;
    ctx = dijun_im_create(&cfg, NULL);
    srv = dijun_im_uds_server_open(sock, ctx, &uerr);
    CHK(srv != NULL && uerr == 0, "uds server open strict");
    CHK(lstat(sock, &sst) == 0 && (sst.st_mode & 0777) == 0600, "P1-3 allow_unpriv=false -> 0600");
    sa.srv = srv;
    sa.reqs = 3;
    CHK(pthread_create(&th, NULL, uds_srv_thread, &sa) == 0, "spawn strict thread");
    CHK(dijun_im_uds_client_request(sock, "SET_SCREEN_OFF_SEC 15", 1000u, resp, sizeof(resp)) == 0 && strstr(resp, "OK SET_SCREEN_OFF_SEC=15") == resp, "priv SET ok");
    CHK(dijun_im_uds_client_request(sock, "TRIGGER", 1000u, resp, sizeof(resp)) == 0 && strstr(resp, "OK TRIGGER_ARMED") == resp, "priv TRIGGER ok");
    CHK(dijun_im_uds_client_request(sock, "CANCEL", 1000u, resp, sizeof(resp)) == 0 && strstr(resp, "OK CANCEL_SET") == resp, "priv CANCEL ok");
    pthread_join(th, NULL);

    /* P0-1 stop_pipe immediate wakeup check */
    dijun_im_uds_server_stop(srv);
    CHK(dijun_im_uds_server_serve_one(srv, 5000) == -ECANCELED, "P0-1 stop_pipe returns -ECANCELED immediately");
    dijun_im_uds_server_close(srv);
    dijun_im_destroy(ctx);
}

typedef struct RaceArg {
    DijunImCtx *ctx;
    int tid;
} RaceArg;

static void *race_worker(void *arg)
{
    RaceArg *ra = (RaceArg *)arg;
    DijunImTelemetry tel = make_nominal_tel();
    DijunImStatus st;
    for (int i = 0; i < 200; ++i) {
        if ((i + ra->tid) % 4 == 0) {
            tel.screen_on = ((i & 1) != 0);
            (void)dijun_im_step(ra->ctx, &tel, 10000u + (uint64_t)i * 1000u);
        } else if ((i + ra->tid) % 4 == 1) {
            dijun_im_request_cancel(ra->ctx);
        } else if ((i + ra->tid) % 4 == 2) {
            (void)dijun_im_request_trigger(ra->ctx);
            (void)dijun_im_set_min_screen_off_sec(ra->ctx, (uint32_t)(10 + (i % 50)));
        } else {
            dijun_im_get_status(ra->ctx, &st);
        }
    }
    return NULL;
}

static void test_concurrency_tsan(void)
{
    DijunImConfig cfg;
    dijun_im_config_defaults(&cfg);
    cfg.min_screen_off_sec = 5u;
    cfg.cooldown_sec = 1u;
    cfg.abort_backoff_sec = 1u;

    HookLog hl;
    memset(&hl, 0, sizeof(hl));
    DijunImOps ops = {
        .user = &hl,
        .run_fbo = hook_fbo,
        .rollback_fbo = hook_rb_fbo,
        .run_cld = hook_cld,
        .rollback_cld = hook_rb_cld,
        .run_antiaging = hook_aa,
        .rollback_antiaging = hook_rb_aa,
        .run_prefetch = hook_pf,
        .rollback_prefetch = hook_rb_pf,
    };
    DijunImCtx *ctx = dijun_im_create(&cfg, &ops);
    hl.ctx = ctx;

    pthread_t ths[4];
    RaceArg args[4];
    for (int i = 0; i < 4; ++i) {
        args[i].ctx = ctx;
        args[i].tid = i;
        CHK(pthread_create(&ths[i], NULL, race_worker, &args[i]) == 0, "spawn race worker");
    }
    for (int i = 0; i < 4; ++i) {
        pthread_join(ths[i], NULL);
    }
    dijun_im_destroy(ctx);
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <work_dir>\n", argv[0]);
        return 2;
    }
    const char *work_dir = argv[1];
    mkdir_p(work_dir);

    int fd_before = count_open_fds();
    test_fsm_and_gates(work_dir);
    test_adapters_and_security(work_dir);
    test_config_adversarial(work_dir);
    test_uds_peercred_and_framing(work_dir);
    test_concurrency_tsan();
    int fd_after = count_open_fds();
    int fd_delta = fd_after - fd_before;
    CHK(fd_delta == 0, "fd_delta must be 0");

    printf("SUMMARY_IDLE_MAINT pass=%d fail=%d fd_delta=%d\n", g_pass, g_fail, fd_delta);
    return (g_fail == 0) ? 0 : 1;
}
