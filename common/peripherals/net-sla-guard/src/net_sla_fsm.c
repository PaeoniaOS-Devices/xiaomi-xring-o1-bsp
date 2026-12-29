/* SPDX-License-Identifier: Apache-2.0 */
/*
 * net_sla_fsm.c - Screen-off wake-guard & game low-latency dual-link policy FSM.
 * Enforces mutex-serialized non-reentrant transitions, monotonic high-watermark
 * clock clamping, saturating u64 arithmetic, UID deduplication, and explicit
 * Fail-Closed error surfacing when kernel modules are absent or return errors.
 */
#define _GNU_SOURCE

#include "net_sla_guard.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <time.h>

struct dijun_sla_fsm {
    pthread_mutex_t lock;
    dijun_sla_policy_t policy;
    dijun_sla_nl_transport_t tp;
    uint32_t state;
    uint8_t screen_on;
    uint8_t dual_link_requested;
    uint8_t dual_link_active;
    uint8_t icmp_guard_active;
    uint8_t sla_active;
    uint32_t active_game_uid_cnt;
    uint32_t active_game_uids[DIJUN_NET_SLA_MAX_GAME_UIDS];
    int32_t last_miicmp_err;
    int32_t last_minet_err;
    int32_t last_miwill_err;
    int32_t last_sla_err;
    uint64_t high_water_ns;
    uint64_t last_transition_ns;
    uint64_t screen_off_since_ns;
    uint64_t screen_off_duration_ns;
    uint64_t transitions;
    uint64_t clock_rollbacks;
    uint64_t icmp_unreach_events;
    uint64_t minet_notify_events;
    uint64_t miwill_reset_events;
    uint64_t sleep_wake_in_window;
    uint64_t sleep_wake_alerts;
    uint64_t early_wake_events;
    uint64_t sla_total_bytes;
};

uint64_t dijun_sla_sat_add_u64(uint64_t a, uint64_t b)
{
    if (a > UINT64_MAX - b) {
        return UINT64_MAX;
    }
    return a + b;
}

uint64_t dijun_sla_sat_sub_u64(uint64_t a, uint64_t b)
{
    return (a >= b) ? (a - b) : 0ULL;
}

uint64_t dijun_sla_now_monotonic_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    if (ts.tv_sec < 0 || ts.tv_nsec < 0) {
        return 0ULL;
    }
    uint64_t sec_ns = (uint64_t)ts.tv_sec;
    if (sec_ns > UINT64_MAX / 1000000000ULL) {
        return UINT64_MAX;
    }
    return dijun_sla_sat_add_u64(sec_ns * 1000000000ULL, (uint64_t)ts.tv_nsec);
}

static uint64_t advance_clock_locked(dijun_sla_fsm_t *fsm, uint64_t now_ns)
{
    if (now_ns < fsm->high_water_ns) {
        fsm->clock_rollbacks = dijun_sla_sat_add_u64(fsm->clock_rollbacks, 1ULL);
        return fsm->high_water_ns;
    }
    fsm->high_water_ns = now_ns;
    return now_ns;
}

static int apply_miwill_locked(dijun_sla_fsm_t *fsm, bool enable)
{
    dijun_sla_miwill_options_t opts;
    memset(&opts, 0, sizeof(opts));
    memcpy(opts.miw_iface, fsm->policy.miwill_iface, sizeof(opts.miw_iface));
    opts.enable = enable ? 1U : 0U;
    if (enable) {
        /*
         * P0-1 Fail-Closed guard: kernel miwill_core.c:547-550 calls
         * miwill_option_gw_addr_set() whenever port_5g != NULL with NO NULL
         * check at lines 458-463. Refuse to send port_5g without a valid
         * unicast non-zero 6-byte gateway MAC.
         */
        if (!fsm->policy.has_gw_addr ||
            dijun_sla_validate_gw_mac(fsm->policy.gw_addr) < 0) {
            fsm->last_miwill_err = -EINVAL;
            return -EINVAL;
        }
        memcpy(opts.mode, fsm->policy.miwill_mode, sizeof(opts.mode));
        opts.has_gw_addr = 1U;
        memcpy(opts.gw_addr, fsm->policy.gw_addr, DIJUN_MIWILL_ETH_ALEN);
        memcpy(opts.port_5g, fsm->policy.port_5g, sizeof(opts.port_5g));
        memcpy(opts.port_24g, fsm->policy.port_24g, sizeof(opts.port_24g));
    }
    int rc = dijun_sla_send_miwill_options(&fsm->tp, &opts);
    fsm->last_miwill_err = rc;
    if (rc == 0) {
        fsm->dual_link_active = enable ? 1U : 0U;
    } else if (!enable && (rc == -ENOENT || rc == -EPROTONOSUPPORT)) {
        /* Module genuinely absent in kernel; otherwise keep prior active state honest (P1-3) */
        fsm->dual_link_active = 0U;
    }
    return rc;
}

static int apply_miicmp_locked(dijun_sla_fsm_t *fsm, bool enable)
{
    int rc = dijun_sla_send_miicmp_toggle(&fsm->tp, enable);
    fsm->last_miicmp_err = rc;
    if (rc == 0) {
        fsm->icmp_guard_active = enable ? 1U : 0U;
    } else if (!enable && (rc == -ENOENT || rc == -EPROTONOSUPPORT)) {
        fsm->icmp_guard_active = 0U;
    }
    return rc;
}

static int apply_sla_enable_locked(dijun_sla_fsm_t *fsm, bool enable)
{
    char cmd[DIJUN_SLA_CONFIG_CMD_MAX];
    size_t clen = 0;
    int rc = dijun_sla_encode_sla_config_cmd("enable", enable ? "1" : "0",
                                             cmd, sizeof(cmd), &clen);
    if (rc == 0) {
        rc = dijun_sla_send_sla_cmd(&fsm->tp, fsm->policy.sla_proc_dir, cmd);
    }
    if (rc == 0 && enable && fsm->policy.sla_port_cnt > 0) {
        char ports_val[DIJUN_SLA_CONFIG_CMD_MAX - 32];
        size_t pos = 0;
        ports_val[0] = '\0';
        for (uint32_t i = 0; i < fsm->policy.sla_port_cnt; i++) {
            int w = snprintf(ports_val + pos, sizeof(ports_val) - pos,
                             (i == 0) ? "%u" : ",%u",
                             (unsigned)fsm->policy.sla_ports[i]);
            if (w < 0 || (size_t)w >= sizeof(ports_val) - pos) {
                rc = -ENOSPC;
                break;
            }
            pos += (size_t)w;
        }
        if (rc == 0) {
            rc = dijun_sla_encode_sla_config_cmd("ports", ports_val,
                                                 cmd, sizeof(cmd), &clen);
        }
        if (rc == 0) {
            rc = dijun_sla_send_sla_cmd(&fsm->tp, fsm->policy.sla_proc_dir, cmd);
        }
    }
    fsm->last_sla_err = rc;
    if (rc == 0) {
        fsm->sla_active = enable ? 1U : 0U;
    } else if (!enable && (rc == -ENOENT || rc == -EPROTONOSUPPORT)) {
        fsm->sla_active = 0U;
    }
    return rc;
}

static int reconcile_locked(dijun_sla_fsm_t *fsm, uint64_t now_ns)
{
    uint64_t t = advance_clock_locked(fsm, now_ns);
    int first_err = 0;

    if (!fsm->policy.enabled) {
        /* P1-5 Fail-Closed: disabled policy refuses fake state transitions */
        fsm->state = DIJUN_SLA_STATE_IDLE;
        fsm->dual_link_active = 0U;
        fsm->icmp_guard_active = 0U;
        fsm->sla_active = 0U;
        return -EOPNOTSUPP;
    }

    if (!fsm->screen_on) {
        /* Screen off: revoke high-power dual-link, clear minet, stop sla, open miicmpfilter */
        int rc_mw = apply_miwill_locked(fsm, false);
        if (rc_mw < 0 && first_err == 0) first_err = rc_mw;

        int rc_mn = dijun_sla_send_minet_set_app(&fsm->tp,
                                                 fsm->policy.use_embedded_minet != 0,
                                                 DIJUN_MINET_OPT_CLEAR, NULL, 0);
        fsm->last_minet_err = rc_mn;
        if (rc_mn < 0 && first_err == 0) first_err = rc_mn;

        int rc_sl = apply_sla_enable_locked(fsm, false);
        if (rc_sl < 0 && first_err == 0) first_err = rc_sl;

        int rc_ic = 0;
        if (fsm->policy.screen_off_icmp_guard) {
            rc_ic = apply_miicmp_locked(fsm, true);
            if (rc_ic < 0 && first_err == 0) first_err = rc_ic;
        } else {
            rc_ic = apply_miicmp_locked(fsm, false);
            if (rc_ic < 0 && first_err == 0) first_err = rc_ic;
        }

        if (fsm->screen_off_since_ns == 0) {
            fsm->screen_off_since_ns = t;
            fsm->sleep_wake_in_window = 0ULL;
        }
        fsm->screen_off_duration_ns = dijun_sla_sat_sub_u64(t, fsm->screen_off_since_ns);
        fsm->state = (first_err < 0) ? DIJUN_SLA_STATE_DEGRADED
                                     : DIJUN_SLA_STATE_SCREEN_OFF_SLEEP;
    } else {
        /* Track early wake against min_sleep_guard_ms (never blocks user waking screen) */
        if (fsm->screen_off_since_ns > 0 && fsm->policy.min_sleep_guard_ms > 0) {
            uint64_t slept_ns = dijun_sla_sat_sub_u64(t, fsm->screen_off_since_ns);
            uint64_t min_ns = (uint64_t)fsm->policy.min_sleep_guard_ms * 1000000ULL;
            if (slept_ns < min_ns) {
                fsm->early_wake_events = dijun_sla_sat_add_u64(fsm->early_wake_events, 1ULL);
            }
        }
        fsm->screen_off_since_ns = 0;
        fsm->screen_off_duration_ns = 0;
        fsm->sleep_wake_in_window = 0ULL;

        int rc_ic = apply_miicmp_locked(fsm, false);
        if (rc_ic < 0 && first_err == 0) first_err = rc_ic;

        if (fsm->active_game_uid_cnt > 0) {
            int rc_mn = dijun_sla_send_minet_set_app(&fsm->tp,
                                                     fsm->policy.use_embedded_minet != 0,
                                                     DIJUN_MINET_OPT_CLEAR, NULL, 0);
            if (rc_mn == 0) {
                rc_mn = dijun_sla_send_minet_set_app(&fsm->tp,
                                                     fsm->policy.use_embedded_minet != 0,
                                                     DIJUN_MINET_OPT_ADD,
                                                     fsm->active_game_uids,
                                                     fsm->active_game_uid_cnt);
            }
            fsm->last_minet_err = rc_mn;
            if (rc_mn < 0 && first_err == 0) first_err = rc_mn;

            int rc_sl = apply_sla_enable_locked(fsm, true);
            if (rc_sl < 0 && first_err == 0) first_err = rc_sl;

            bool want_dl = (fsm->policy.dual_link_allowed && fsm->dual_link_requested);
            int rc_mw = apply_miwill_locked(fsm, want_dl);
            if (rc_mw < 0 && first_err == 0) first_err = rc_mw;

            fsm->state = (first_err < 0) ? DIJUN_SLA_STATE_DEGRADED
                                         : DIJUN_SLA_STATE_GAME_BOOST;
        } else {
            int rc_mn = dijun_sla_send_minet_set_app(&fsm->tp,
                                                     fsm->policy.use_embedded_minet != 0,
                                                     DIJUN_MINET_OPT_CLEAR, NULL, 0);
            fsm->last_minet_err = rc_mn;
            if (rc_mn < 0 && first_err == 0) first_err = rc_mn;

            int rc_sl = apply_sla_enable_locked(fsm, false);
            if (rc_sl < 0 && first_err == 0) first_err = rc_sl;

            int rc_mw = apply_miwill_locked(fsm, false);
            if (rc_mw < 0 && first_err == 0) first_err = rc_mw;

            fsm->state = (first_err < 0) ? DIJUN_SLA_STATE_DEGRADED
                                         : DIJUN_SLA_STATE_IDLE;
        }
    }

    fsm->last_transition_ns = t;
    fsm->transitions = dijun_sla_sat_add_u64(fsm->transitions, 1ULL);
    return first_err;
}

dijun_sla_fsm_t *dijun_sla_fsm_create(const dijun_sla_policy_t *policy,
                                      const dijun_sla_nl_transport_t *tp,
                                      uint64_t initial_now_ns)
{
    if (!policy) {
        return NULL;
    }
    if (dijun_sla_validate_ifname(policy->miwill_iface) < 0 ||
        dijun_sla_validate_ifname(policy->port_5g) < 0 ||
        dijun_sla_validate_ifname(policy->port_24g) < 0 ||
        strcmp(policy->sla_proc_dir, DIJUN_SLA_DEFAULT_PROC_DIR) != 0) {
        return NULL;
    }
    if (policy->has_gw_addr && dijun_sla_validate_gw_mac(policy->gw_addr) < 0) {
        return NULL;
    }
    if (strcmp(policy->miwill_mode, DIJUN_MIWILL_MODE_REDUDANCY) != 0 &&
        strcmp(policy->miwill_mode, DIJUN_MIWILL_MODE_RANDOM) != 0) {
        return NULL;
    }
    if (policy->game_uid_cnt > DIJUN_NET_SLA_MAX_GAME_UIDS ||
        policy->sla_port_cnt > DIJUN_NET_SLA_MAX_SLA_PORTS) {
        return NULL;
    }
    for (uint32_t i = 0; i < policy->game_uid_cnt; i++) {
        if (policy->game_uids[i] == 0 || policy->game_uids[i] == UINT32_MAX) {
            return NULL;
        }
    }

    dijun_sla_fsm_t *fsm = calloc(1, sizeof(*fsm));
    if (!fsm) {
        return NULL;
    }
    if (pthread_mutex_init(&fsm->lock, NULL) != 0) {
        free(fsm);
        return NULL;
    }
    fsm->policy = *policy;
    /* P1-5: validate and deduplicate preconfigured policy->game_uids */
    for (uint32_t i = 0; i < policy->game_uid_cnt; i++) {
        uint32_t uid = policy->game_uids[i];
        bool dup = false;
        for (uint32_t j = 0; j < fsm->active_game_uid_cnt; j++) {
            if (fsm->active_game_uids[j] == uid) {
                dup = true;
                break;
            }
        }
        if (!dup && fsm->active_game_uid_cnt < DIJUN_NET_SLA_MAX_GAME_UIDS) {
            fsm->active_game_uids[fsm->active_game_uid_cnt++] = uid;
        }
    }
    if (tp) {
        fsm->tp = *tp;
    } else {
        (void)dijun_sla_nl_default_transport(&fsm->tp);
    }
    fsm->state = DIJUN_SLA_STATE_IDLE;
    fsm->screen_on = 1U;
    fsm->high_water_ns = initial_now_ns;
    fsm->last_transition_ns = initial_now_ns;
    return fsm;
}

void dijun_sla_fsm_destroy(dijun_sla_fsm_t *fsm)
{
    if (!fsm) {
        return;
    }
    pthread_mutex_destroy(&fsm->lock);
    free(fsm);
}

int dijun_sla_fsm_set_screen(dijun_sla_fsm_t *fsm, bool screen_on, uint64_t now_ns)
{
    if (!fsm) {
        return -EINVAL;
    }
    pthread_mutex_lock(&fsm->lock);
    if (!fsm->policy.enabled) {
        (void)advance_clock_locked(fsm, now_ns);
        pthread_mutex_unlock(&fsm->lock);
        return -EOPNOTSUPP;
    }
    fsm->screen_on = screen_on ? 1U : 0U;
    int rc = reconcile_locked(fsm, now_ns);
    pthread_mutex_unlock(&fsm->lock);
    return rc;
}

int dijun_sla_fsm_game_add(dijun_sla_fsm_t *fsm, uint32_t target_uid, uint64_t now_ns)
{
    if (!fsm || target_uid == 0 || target_uid == UINT32_MAX) {
        return -EINVAL;
    }
    pthread_mutex_lock(&fsm->lock);
    if (!fsm->policy.enabled) {
        (void)advance_clock_locked(fsm, now_ns);
        pthread_mutex_unlock(&fsm->lock);
        return -EOPNOTSUPP;
    }
    /* Deduplicate because minet_core.c add_app() does not dedup UIDs */
    for (uint32_t i = 0; i < fsm->active_game_uid_cnt; i++) {
        if (fsm->active_game_uids[i] == target_uid) {
            (void)advance_clock_locked(fsm, now_ns);
            pthread_mutex_unlock(&fsm->lock);
            return 0;
        }
    }
    if (fsm->active_game_uid_cnt >= DIJUN_NET_SLA_MAX_GAME_UIDS) {
        pthread_mutex_unlock(&fsm->lock);
        return -ENOSPC;
    }
    fsm->active_game_uids[fsm->active_game_uid_cnt++] = target_uid;
    int rc = reconcile_locked(fsm, now_ns);
    pthread_mutex_unlock(&fsm->lock);
    return rc;
}

int dijun_sla_fsm_game_del(dijun_sla_fsm_t *fsm, uint32_t target_uid, uint64_t now_ns)
{
    if (!fsm || target_uid == 0 || target_uid == UINT32_MAX) {
        return -EINVAL;
    }
    pthread_mutex_lock(&fsm->lock);
    if (!fsm->policy.enabled) {
        (void)advance_clock_locked(fsm, now_ns);
        pthread_mutex_unlock(&fsm->lock);
        return -EOPNOTSUPP;
    }
    bool found = false;
    for (uint32_t i = 0; i < fsm->active_game_uid_cnt; i++) {
        if (fsm->active_game_uids[i] == target_uid) {
            for (uint32_t j = i; j + 1U < fsm->active_game_uid_cnt; j++) {
                fsm->active_game_uids[j] = fsm->active_game_uids[j + 1U];
            }
            fsm->active_game_uid_cnt--;
            fsm->active_game_uids[fsm->active_game_uid_cnt] = 0;
            found = true;
            break;
        }
    }
    if (!found) {
        (void)advance_clock_locked(fsm, now_ns);
        pthread_mutex_unlock(&fsm->lock);
        return -ENOENT;
    }
    int rc = reconcile_locked(fsm, now_ns);
    pthread_mutex_unlock(&fsm->lock);
    return rc;
}

int dijun_sla_fsm_game_clear(dijun_sla_fsm_t *fsm, uint64_t now_ns)
{
    if (!fsm) {
        return -EINVAL;
    }
    pthread_mutex_lock(&fsm->lock);
    if (!fsm->policy.enabled) {
        (void)advance_clock_locked(fsm, now_ns);
        pthread_mutex_unlock(&fsm->lock);
        return -EOPNOTSUPP;
    }
    memset(fsm->active_game_uids, 0, sizeof(fsm->active_game_uids));
    fsm->active_game_uid_cnt = 0;
    int rc = reconcile_locked(fsm, now_ns);
    pthread_mutex_unlock(&fsm->lock);
    return rc;
}

int dijun_sla_fsm_set_dual_link(dijun_sla_fsm_t *fsm, bool enable, uint64_t now_ns)
{
    if (!fsm) {
        return -EINVAL;
    }
    pthread_mutex_lock(&fsm->lock);
    if (!fsm->policy.enabled) {
        (void)advance_clock_locked(fsm, now_ns);
        pthread_mutex_unlock(&fsm->lock);
        return -EOPNOTSUPP;
    }
    if (enable && !fsm->policy.dual_link_allowed) {
        (void)advance_clock_locked(fsm, now_ns);
        pthread_mutex_unlock(&fsm->lock);
        return -EPERM;
    }
    fsm->dual_link_requested = enable ? 1U : 0U;
    int rc = reconcile_locked(fsm, now_ns);
    pthread_mutex_unlock(&fsm->lock);
    return rc;
}

int dijun_sla_fsm_set_miwill_gw_addr(dijun_sla_fsm_t *fsm,
                                     const uint8_t gw_addr[DIJUN_MIWILL_ETH_ALEN],
                                     uint64_t now_ns)
{
    if (!fsm || dijun_sla_validate_gw_mac(gw_addr) < 0) {
        return -EINVAL;
    }
    pthread_mutex_lock(&fsm->lock);
    (void)advance_clock_locked(fsm, now_ns);
    memcpy(fsm->policy.gw_addr, gw_addr, DIJUN_MIWILL_ETH_ALEN);
    fsm->policy.has_gw_addr = 1U;
    pthread_mutex_unlock(&fsm->lock);
    return 0;
}

int dijun_sla_fsm_reset(dijun_sla_fsm_t *fsm, uint64_t now_ns)
{
    if (!fsm) {
        return -EINVAL;
    }
    pthread_mutex_lock(&fsm->lock);
    if (!fsm->policy.enabled) {
        (void)advance_clock_locked(fsm, now_ns);
        pthread_mutex_unlock(&fsm->lock);
        return -EOPNOTSUPP;
    }
    fsm->screen_on = 1U;
    fsm->dual_link_requested = 0U;
    memset(fsm->active_game_uids, 0, sizeof(fsm->active_game_uids));
    fsm->active_game_uid_cnt = 0;
    fsm->screen_off_since_ns = 0;
    fsm->screen_off_duration_ns = 0;
    fsm->sleep_wake_in_window = 0ULL;
    int rc = reconcile_locked(fsm, now_ns);
    pthread_mutex_unlock(&fsm->lock);
    return rc;
}

int dijun_sla_fsm_record_miicmp_event(dijun_sla_fsm_t *fsm,
                                      const dijun_sla_miicmp_event_t *evt,
                                      uint64_t now_ns)
{
    if (!fsm || !evt) {
        return -EINVAL;
    }
    pthread_mutex_lock(&fsm->lock);
    (void)advance_clock_locked(fsm, now_ns);
    fsm->icmp_unreach_events = dijun_sla_sat_add_u64(fsm->icmp_unreach_events, 1ULL);
    if (!fsm->screen_on && fsm->policy.max_wake_events_window > 0) {
        fsm->sleep_wake_in_window = dijun_sla_sat_add_u64(fsm->sleep_wake_in_window, 1ULL);
        if (fsm->sleep_wake_in_window > (uint64_t)fsm->policy.max_wake_events_window) {
            fsm->sleep_wake_alerts = dijun_sla_sat_add_u64(fsm->sleep_wake_alerts, 1ULL);
        }
    }
    pthread_mutex_unlock(&fsm->lock);
    return 0;
}

int dijun_sla_fsm_record_minet_event(dijun_sla_fsm_t *fsm,
                                     const dijun_sla_minet_event_t *evt,
                                     uint64_t now_ns)
{
    if (!fsm || !evt) {
        return -EINVAL;
    }
    pthread_mutex_lock(&fsm->lock);
    (void)advance_clock_locked(fsm, now_ns);
    fsm->minet_notify_events = dijun_sla_sat_add_u64(fsm->minet_notify_events, 1ULL);
    uint64_t delta = dijun_sla_sat_add_u64(evt->total_in_bytes, evt->total_out_bytes);
    fsm->sla_total_bytes = dijun_sla_sat_add_u64(fsm->sla_total_bytes, delta);
    pthread_mutex_unlock(&fsm->lock);
    return 0;
}

int dijun_sla_fsm_record_miwill_event(dijun_sla_fsm_t *fsm,
                                      const dijun_sla_miwill_event_t *evt,
                                      uint64_t now_ns)
{
    if (!fsm || !evt) {
        return -EINVAL;
    }
    pthread_mutex_lock(&fsm->lock);
    uint64_t t = advance_clock_locked(fsm, now_ns);
    int rc = 0;
    if (evt->has_reset) {
        fsm->miwill_reset_events = dijun_sla_sat_add_u64(fsm->miwill_reset_events, 1ULL);
        fsm->dual_link_active = 0U;
        fsm->dual_link_requested = 0U;
        fsm->state = fsm->screen_on ? DIJUN_SLA_STATE_IDLE : DIJUN_SLA_STATE_SCREEN_OFF_SLEEP;
        fsm->last_transition_ns = t;
    }
    pthread_mutex_unlock(&fsm->lock);
    return rc;
}

int dijun_sla_fsm_get_status(dijun_sla_fsm_t *fsm, uint64_t now_ns,
                             dijun_sla_status_snapshot_t *out)
{
    if (!fsm || !out) {
        return -EINVAL;
    }
    memset(out, 0, sizeof(*out));
    pthread_mutex_lock(&fsm->lock);
    uint64_t t = advance_clock_locked(fsm, now_ns);
    if (!fsm->screen_on && fsm->screen_off_since_ns > 0) {
        fsm->screen_off_duration_ns = dijun_sla_sat_sub_u64(t, fsm->screen_off_since_ns);
    }
    out->state = fsm->state;
    out->screen_on = fsm->screen_on;
    out->dual_link_requested = fsm->dual_link_requested;
    out->dual_link_active = fsm->dual_link_active;
    out->icmp_guard_active = fsm->icmp_guard_active;
    out->active_game_uid_cnt = fsm->active_game_uid_cnt;
    memcpy(out->active_game_uids, fsm->active_game_uids, sizeof(out->active_game_uids));
    out->last_miicmp_err = fsm->last_miicmp_err;
    out->last_minet_err = fsm->last_minet_err;
    out->last_miwill_err = fsm->last_miwill_err;
    out->last_sla_err = fsm->last_sla_err;
    out->monotonic_high_water_ns = fsm->high_water_ns;
    out->last_transition_ns = fsm->last_transition_ns;
    out->screen_off_duration_ns = fsm->screen_off_duration_ns;
    out->transitions = fsm->transitions;
    out->clock_rollbacks = fsm->clock_rollbacks;
    out->icmp_unreach_events = fsm->icmp_unreach_events;
    out->minet_notify_events = fsm->minet_notify_events;
    out->miwill_reset_events = fsm->miwill_reset_events;
    out->sleep_wake_alerts = fsm->sleep_wake_alerts;
    out->early_wake_events = fsm->early_wake_events;
    out->sla_total_bytes = fsm->sla_total_bytes;
    pthread_mutex_unlock(&fsm->lock);
    return 0;
}
