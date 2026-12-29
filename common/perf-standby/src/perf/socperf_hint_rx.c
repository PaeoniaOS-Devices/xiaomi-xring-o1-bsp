/* SPDX-License-Identifier: Apache-2.0 */
/*
 * socperf_hint_rx.c -- Event-driven SocPerf semantic receiver & arbitration
 * state machine for dijun_xring_perf_daemon.
 *
 * Security & power invariants:
 *   - Abstract namespace AF_UNIX SOCK_DGRAM (zero filesystem path / chmod / stale socket).
 *   - Kernel-enforced SO_PASSCRED / SCM_CREDENTIALS UID allowlist (root, ressched 1096,
 *     optional socperf uid; test mode also allows geteuid()).
 *   - Full CRC32 + exact wire length + monotonic freshness validation.
 *   - Screen-off / AOD unconditionally clears active hints and disables arbitration.
 *   - Thermal WARN attenuates hints; Thermal CRIT/EMERG zeroes all SocPerf lifts.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "socperf_hint_rx.h"

#include <ctype.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

/* Verified XRING O1 same-voltage sweetspots & ceilings (mirror perf_daemon) */
#define SP_O1_P0_FLOOR_KHZ       1228800ULL
#define SP_O1_P0_BOOST_KHZ       1411200ULL
#define SP_O1_P0_CAP_KHZ         1603200ULL

#define SP_O1_P2_TOUCH_KHZ       1363200ULL
#define SP_O1_P2_FLING_KHZ       1536000ULL
#define SP_O1_P2_START_KHZ       1718400ULL
#define SP_O1_P2_CAP_KHZ         1891200ULL

#define SP_O1_P4_TOUCH_KHZ       1555200ULL
#define SP_O1_P4_FLING_KHZ       1900800ULL
#define SP_O1_P4_CAM_KHZ         2236800ULL
#define SP_O1_P4_START_KHZ       2544000ULL
#define SP_O1_P4_CAP_KHZ         2812800ULL

#define SP_O1_P8_FLING_KHZ       1891200ULL
#define SP_O1_P8_CAM_KHZ         2592000ULL
#define SP_O1_P8_START_KHZ       2793600ULL
#define SP_O1_P8_CAP_KHZ         3148800ULL

#define SP_O1_GPU_TOUCH_HZ      334230000ULL
#define SP_O1_GPU_FLING_HZ      441600000ULL
#define SP_O1_GPU_CAM_HZ        556800000ULL
#define SP_O1_GPU_GAME_HZ       672000000ULL
#define SP_O1_GPU_CAP_HZ        960000000ULL

#define SP_O1_DDR_TOUCH_HZ     1672000000ULL
#define SP_O1_DDR_FLING_HZ     2133000000ULL
#define SP_O1_DDR_START_HZ     2750000000ULL
#define SP_O1_DDR_CAM_HZ       3608000000ULL
#define SP_O1_DDR_CAP_HZ       4200000000ULL

/* Thermal & perf mode numeric mirrors matching dijun_xring_perf_daemon.c */
#define SP_THERM_NORMAL          0
#define SP_THERM_WARN            1
#define SP_THERM_CRIT            2
#define SP_THERM_EMERG           3
#define SP_MODE_POWERSAVE        0

const char *dijun_socperf_scene_name(dijun_socperf_scene_t scene)
{
    switch (scene) {
    case DIJUN_SP_SCENE_TOUCH_RENDER: return "TOUCH_RENDER";
    case DIJUN_SP_SCENE_FLING:        return "FLING";
    case DIJUN_SP_SCENE_APP_START:    return "APP_START";
    case DIJUN_SP_SCENE_CAMERA:       return "CAMERA";
    case DIJUN_SP_SCENE_GAME:         return "GAME";
    case DIJUN_SP_SCENE_NONE:
    default:                          return "NONE";
    }
}

bool dijun_socperf_arb_effect_equal(const dijun_socperf_arb_target_t *a,
                                    const dijun_socperf_arb_target_t *b)
{
    if (!a || !b) {
        return false;
    }
    return a->active == b->active &&
           a->scene == b->scene &&
           a->keep_interaction == b->keep_interaction &&
           a->cpu_min_khz[0] == b->cpu_min_khz[0] &&
           a->cpu_min_khz[1] == b->cpu_min_khz[1] &&
           a->cpu_min_khz[2] == b->cpu_min_khz[2] &&
           a->cpu_min_khz[3] == b->cpu_min_khz[3] &&
           a->gpu_min_hz == b->gpu_min_hz &&
           a->ddr_min_hz == b->ddr_min_hz &&
           a->l3_min_pct == b->l3_min_pct &&
           a->top_uclamp_min == b->top_uclamp_min &&
           a->fg_uclamp_min == b->fg_uclamp_min &&
           a->therm_clamped == b->therm_clamped;
}

static bool sp_str_contains_ci(const char *hay, const char *needle)
{
    if (!hay || !needle || needle[0] == '\0') {
        return false;
    }
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p != '\0'; p++) {
        size_t i = 0U;
        while (i < nlen && p[i] != '\0' &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) {
            return true;
        }
    }
    return false;
}

static bool sp_uid_allowed(const dijun_socperf_rx_t *rx, uid_t uid)
{
    if (uid == 0U || uid == (uid_t)DIJUN_SP_RX_UID_RESSCHED) {
        return true;
    }
    if (rx->allow_self_uid && uid == geteuid()) {
        return true;
    }
    for (size_t i = 0; i < rx->extra_allowed_uid_count; i++) {
        if (uid == rx->extra_allowed_uid[i]) {
            return true;
        }
    }
    return false;
}

static void sp_resolve_extra_uids(dijun_socperf_rx_t *rx)
{
    rx->extra_allowed_uid_count = 0U;
    /* Direct read of /system/etc/passwd avoids OHOS musl getpwnam_r() falling back
     * to __nscd_query("/var/run/nscd/socket") when "socperf" is absent from passwd. */
    FILE *fp = fopen("/system/etc/passwd", "re");
    if (!fp && rx->allow_self_uid) {
        fp = fopen("/etc/passwd", "re");
    }
    if (!fp) {
        return;
    }
    char line[256];
    while (fgets(line, sizeof(line), fp) != NULL && rx->extra_allowed_uid_count < 2U) {
        char *c1 = strchr(line, ':');
        if (!c1) {
            continue;
        }
        *c1 = '\0';
        if (strcmp(line, "ressched") != 0 && strcmp(line, "socperf") != 0) {
            continue;
        }
        char *c2 = strchr(c1 + 1, ':');
        if (!c2) {
            continue;
        }
        char *endp = NULL;
        unsigned long u = strtoul(c2 + 1, &endp, 10);
        if (endp && (*endp == ':' || *endp == '\0' || *endp == '\n') && u <= 65534UL) {
            uid_t uid = (uid_t)u;
            bool dup = (uid == 0U || uid == (uid_t)DIJUN_SP_RX_UID_RESSCHED);
            for (size_t j = 0; j < rx->extra_allowed_uid_count; j++) {
                if (rx->extra_allowed_uid[j] == uid) {
                    dup = true;
                }
            }
            if (!dup) {
                rx->extra_allowed_uid[rx->extra_allowed_uid_count++] = uid;
            }
        }
    }
    fclose(fp);
}

int dijun_socperf_rx_open(dijun_socperf_rx_t *rx, const char *sock_name, bool allow_self_uid)
{
    if (!rx) {
        return -EINVAL;
    }
    memset(rx, 0, sizeof(*rx));
    rx->fd = -1;
    rx->allow_self_uid = allow_self_uid;
    sp_resolve_extra_uids(rx);

    const char *name = (sock_name && sock_name[0] != '\0') ? sock_name : DIJUN_SOCPERF_SOCK_NAME;
    size_t nlen = strlen(name);
    if (nlen == 0U || nlen >= sizeof(rx->sock_name)) {
        return -EINVAL;
    }
    memcpy(rx->sock_name, name, nlen + 1U);

    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -errno;
    }
    int rcvbuf = DIJUN_SP_RX_RCVBUF_BYTES;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, (socklen_t)sizeof(rcvbuf));
    int passcred = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_PASSCRED, &passcred, (socklen_t)sizeof(passcred)) != 0) {
        int err = -errno;
        close(fd);
        return err;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    addr.sun_path[0] = '\0';
    memcpy(&addr.sun_path[1], rx->sock_name, nlen);
    socklen_t addrlen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1U + nlen);

    if (bind(fd, (const struct sockaddr *)&addr, addrlen) != 0) {
        int err = -errno;
        close(fd);
        return err;
    }
    rx->fd = fd;
    return 0;
}

void dijun_socperf_rx_close(dijun_socperf_rx_t *rx)
{
    if (!rx) {
        return;
    }
    if (rx->fd >= 0) {
        close(rx->fd);
        rx->fd = -1;
    }
    (void)dijun_socperf_rx_clear_active(rx);
}

bool dijun_socperf_rx_clear_active(dijun_socperf_rx_t *rx)
{
    if (!rx) {
        return false;
    }
    bool had_any = (rx->last_scene != DIJUN_SP_SCENE_NONE ||
                    rx->scenario_str[0] != '\0' ||
                    rx->scenario_perf_mode ||
                    rx->scenario_camera_mode ||
                    rx->scenario_game_mode);
    for (size_t i = 0; i < DIJUN_SP_RX_MAX_SLOTS; i++) {
        if (rx->votes[i].active) {
            had_any = true;
            rx->votes[i].active = false;
        }
    }
    rx->scenario_str[0] = '\0';
    rx->scenario_expire_ms = 0ULL;
    rx->scenario_perf_expire_ms = 0ULL;
    rx->scenario_camera_expire_ms = 0ULL;
    rx->scenario_game_expire_ms = 0ULL;
    rx->scenario_perf_mode = false;
    rx->scenario_camera_mode = false;
    rx->scenario_game_mode = false;
    rx->last_scene = DIJUN_SP_SCENE_NONE;
    rx->last_therm_clamped = false;
    rx->last_therm_clamp_level = 0;
    return had_any;
}

uint32_t dijun_socperf_rx_flush_socket(dijun_socperf_rx_t *rx)
{
    if (!rx || rx->fd < 0) {
        return 0U;
    }
    uint32_t flushed = 0U;
    uint8_t sink[sizeof(dijun_socperf_pkt_t)];
    for (uint32_t i = 0; i < 256U; i++) {
        ssize_t n = recv(rx->fd, sink, sizeof(sink), MSG_DONTWAIT);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        flushed++;
    }
    rx->rx_flushed_screen_off += flushed;
    return flushed;
}

/* Only track positive semantic boost signals & hard thermal suppression IDs (29 IDs < 48 slots).
 * Prevents max_freq limits, gov_ and mips_ idle tunables (e.g. weak-interaction cmd=9101/9102),
 * and drg/isolation/nonvip suppression commands from evicting boost votes or falsely lifting floors. */
static bool sp_is_tracked_res_id(int32_t res_id)
{
    switch (res_id) {
    case DIJUN_SP_RES_LIT_CPU_MIN:
    case DIJUN_SP_RES_MID_CPU_MIN:
    case DIJUN_SP_RES_BIG_CPU_MIN:
    case DIJUN_SP_RES_BIG2_CPU_MIN:
    case DIJUN_SP_RES_GPU_MIN:
    case DIJUN_SP_RES_DDR_MIN:
    case DIJUN_SP_RES_L3C_MIN:
    case DIJUN_SP_RES_NPU_MIN:
    case DIJUN_SP_RES_IPA_POWER:
    case DIJUN_SP_RES_UCLAMP_FG:
    case DIJUN_SP_RES_UCLAMP_TOP_APP:
    case DIJUN_SP_RES_UCLAMP_GRAPHIC:
    case DIJUN_SP_RES_UCLAMP_BOOST:
    case DIJUN_SP_RES_UCLAMP_SELF_RENDER:
    case DIJUN_SP_RES_UCLAMP_GFX_HIGH:
    case DIJUN_SP_RES_UCLAMP_GFX_NORMAL:
    case DIJUN_SP_RES_UCLAMP_FG_CUST:
    case DIJUN_SP_RES_UCLAMP_TOP_APP_CUST:
    case DIJUN_SP_RES_UCLAMP_GRAPHIC_CUST:
    case DIJUN_SP_RES_UCLAMP_BOOST_CUST:
    case DIJUN_SP_RES_UCLAMP_VIP_CUST:
    case DIJUN_SP_RES_UCLAMP_SELF_RENDER_CUST:
    case DIJUN_SP_RES_UCLAMP_GFX_HIGH_CUST:
    case DIJUN_SP_RES_UCLAMP_GFX_NORMAL_CUST:
    case DIJUN_SP_RES_GLOBAL_BOOST:
    case DIJUN_SP_RES_THERM_HARD_LIMIT:
    case DIJUN_SP_RES_THERM_FORCE_LIMIT:
    case DIJUN_SP_RES_CPU_HYPER_BOOST:
    case DIJUN_SP_RES_APPSTART_NOTIFY:
        return true;
    default:
        return false;
    }
}

static bool sp_is_effective_release(int32_t res_id, int64_t val, int64_t ttl_ms)
{
    if (ttl_ms <= 0LL || val == -1LL || val == (int64_t)INT32_MAX || val <= 0LL) {
        return true;
    }
    switch (res_id) {
    case DIJUN_SP_RES_LIT_CPU_MIN:    return val <= 334230LL;
    case DIJUN_SP_RES_MID_CPU_MIN:    return val <= 417790LL;
    case DIJUN_SP_RES_BIG_CPU_MIN:    return val <= 691200LL;
    case DIJUN_SP_RES_BIG2_CPU_MIN:   return val <= 1891200LL;
    case DIJUN_SP_RES_GPU_MIN:        return val <= 52225000LL;
    case DIJUN_SP_RES_DDR_MIN:        return val <= 836000000LL;
    case DIJUN_SP_RES_L3C_MIN:        return val <= 335000000LL;
    case DIJUN_SP_RES_NPU_MIN:        return val <= 177000000LL;
    case DIJUN_SP_RES_IPA_POWER:      return val < 8500LL;
    case DIJUN_SP_RES_GLOBAL_BOOST:   return val < 110LL;
    case DIJUN_SP_RES_CPU_HYPER_BOOST:return val <= 100LL;
    default:                          return false;
    }
}

static int sp_clamp_uclamp_val(int64_t v)
{
    if (v <= 0LL) {
        return 0;
    }
    if (v > 1000LL) {
        return 1000;
    }
    return (int)v;
}

static bool sp_upsert_vote(dijun_socperf_rx_t *rx, int32_t res_id, int64_t val,
                           int64_t ttl_ms, uint64_t now_ms)
{
    if (!sp_is_tracked_res_id(res_id)) {
        return false;
    }
    bool is_release = sp_is_effective_release(res_id, val, ttl_ms);
    int free_idx = -1;
    int oldest_idx = 0;
    uint64_t oldest_exp = UINT64_MAX;

    for (size_t i = 0; i < DIJUN_SP_RX_MAX_SLOTS; i++) {
        if (rx->votes[i].active && rx->votes[i].res_id == res_id) {
            if (is_release) {
                rx->votes[i].active = false;
                return true;
            }
            uint64_t new_exp = now_ms + (uint64_t)ttl_ms;
            bool changed = (rx->votes[i].value != val ||
                            rx->votes[i].ttl_orig_ms != (uint64_t)ttl_ms);
            rx->votes[i].value = val;
            rx->votes[i].ttl_orig_ms = (uint64_t)ttl_ms;
            rx->votes[i].expire_mono_ms = new_exp;
            return changed;
        }
        if (!rx->votes[i].active && free_idx < 0) {
            free_idx = (int)i;
        } else if (rx->votes[i].active && rx->votes[i].expire_mono_ms < oldest_exp) {
            oldest_exp = rx->votes[i].expire_mono_ms;
            oldest_idx = (int)i;
        }
    }

    if (is_release) {
        return false;
    }
    int slot = (free_idx >= 0) ? free_idx : oldest_idx;
    rx->votes[slot].active = true;
    rx->votes[slot].res_id = res_id;
    rx->votes[slot].value = val;
    rx->votes[slot].ttl_orig_ms = (uint64_t)ttl_ms;
    rx->votes[slot].expire_mono_ms = now_ms + (uint64_t)ttl_ms;
    return true;
}

static void sp_refresh_scenario_earliest_exp(dijun_socperf_rx_t *rx)
{
    uint64_t earliest = 0ULL;
    if (rx->scenario_perf_mode && rx->scenario_perf_expire_ms > 0ULL &&
        (earliest == 0ULL || rx->scenario_perf_expire_ms < earliest)) {
        earliest = rx->scenario_perf_expire_ms;
    }
    if (rx->scenario_camera_mode && rx->scenario_camera_expire_ms > 0ULL &&
        (earliest == 0ULL || rx->scenario_camera_expire_ms < earliest)) {
        earliest = rx->scenario_camera_expire_ms;
    }
    if (rx->scenario_game_mode && rx->scenario_game_expire_ms > 0ULL &&
        (earliest == 0ULL || rx->scenario_game_expire_ms < earliest)) {
        earliest = rx->scenario_game_expire_ms;
    }
    rx->scenario_expire_ms = earliest;
}

static bool sp_apply_scenario(dijun_socperf_rx_t *rx, const char *scene_str, uint64_t now_ms)
{
    bool prev_perf = rx->scenario_perf_mode;
    bool prev_cam = rx->scenario_camera_mode;
    bool prev_game = rx->scenario_game_mode;
    char prev_str[DIJUN_SOCPERF_SCENE_STR_MAX];
    memcpy(prev_str, rx->scenario_str, sizeof(prev_str));

    size_t slen = strlen(scene_str);
    if (slen >= sizeof(rx->scenario_str)) {
        slen = sizeof(rx->scenario_str) - 1U;
    }
    memcpy(rx->scenario_str, scene_str, slen);
    rx->scenario_str[slen] = '\0';

    bool is_off_or_exit = sp_str_contains_ci(scene_str, ":off") ||
                          sp_str_contains_ci(scene_str, ":exit");
    if (sp_str_contains_ci(scene_str, "normalMode") ||
        sp_str_contains_ci(scene_str, ":default") ||
        sp_str_contains_ci(scene_str, "powerSave") ||
        sp_str_contains_ci(scene_str, "power:powerMode")) {
        /* Note: in HMOS socperf_boost_config_ext.xml, power:powerMode is the low-power profile */
        rx->scenario_perf_mode = false;
        rx->scenario_camera_mode = false;
        rx->scenario_game_mode = false;
        rx->scenario_perf_expire_ms = 0ULL;
        rx->scenario_camera_expire_ms = 0ULL;
        rx->scenario_game_expire_ms = 0ULL;
    } else if (is_off_or_exit && sp_str_contains_ci(scene_str, "camera")) {
        rx->scenario_camera_mode = false;
        rx->scenario_camera_expire_ms = 0ULL;
    } else if (is_off_or_exit && sp_str_contains_ci(scene_str, "game")) {
        rx->scenario_game_mode = false;
        rx->scenario_game_expire_ms = 0ULL;
    } else if (is_off_or_exit) {
        rx->scenario_perf_mode = false;
        rx->scenario_camera_mode = false;
        rx->scenario_game_mode = false;
        rx->scenario_perf_expire_ms = 0ULL;
        rx->scenario_camera_expire_ms = 0ULL;
        rx->scenario_game_expire_ms = 0ULL;
    } else if (sp_str_contains_ci(scene_str, "camera")) {
        rx->scenario_camera_mode = true;
        rx->scenario_camera_expire_ms = now_ms + 10000ULL;
        rx->scenario_game_mode = false;
        rx->scenario_game_expire_ms = 0ULL;
    } else if (sp_str_contains_ci(scene_str, "game")) {
        rx->scenario_game_mode = true;
        rx->scenario_game_expire_ms = now_ms + DIJUN_SP_RX_SCENE_TTL_MS;
        rx->scenario_camera_mode = false;
        rx->scenario_camera_expire_ms = 0ULL;
    } else if (sp_str_contains_ci(scene_str, "perfMode")) {
        rx->scenario_perf_mode = true;
        rx->scenario_perf_expire_ms = now_ms + DIJUN_SP_RX_SCENE_TTL_MS;
    }
    sp_refresh_scenario_earliest_exp(rx);

    return (prev_perf != rx->scenario_perf_mode ||
            prev_cam != rx->scenario_camera_mode ||
            prev_game != rx->scenario_game_mode ||
            strcmp(prev_str, rx->scenario_str) != 0);
}

bool dijun_socperf_rx_ingest_packet(dijun_socperf_rx_t *rx,
                                    const void *buf, size_t len,
                                    uid_t sender_uid, uint64_t now_ms,
                                    bool *out_changed)
{
    if (out_changed) {
        *out_changed = false;
    }
    if (!rx || !buf) {
        return false;
    }
    if (!sp_uid_allowed(rx, sender_uid)) {
        rx->rx_rejected_uid++;
        return false;
    }
    if (!dijun_socperf_pkt_validate(buf, len)) {
        rx->rx_rejected_malformed++;
        return false;
    }

    dijun_socperf_pkt_t pkt;
    memset(&pkt, 0, sizeof(pkt));
    memcpy(&pkt, buf, len);

    if (!rx->ignore_clock_skew_for_test && now_ms > 0ULL) {
        if ((now_ms > pkt.sent_mono_ms && (now_ms - pkt.sent_mono_ms) > DIJUN_SOCPERF_MAX_CLOCK_SKEW_MS) ||
            (pkt.sent_mono_ms > now_ms && (pkt.sent_mono_ms - now_ms) > DIJUN_SOCPERF_MAX_CLOCK_SKEW_MS)) {
            rx->rx_rejected_stale++;
            return false;
        }
    }

    rx->rx_packets_ok++;
    rx->last_seq = pkt.seq;
    rx->has_last_seq = true;

    bool changed = false;
    if (pkt.msg_type == (uint16_t)DIJUN_SP_MSG_RES_BATCH) {
        rx->rx_batches++;
        if ((pkt.flags & DIJUN_SP_FLAG_RESET_HINT) != 0U) {
            rx->rx_resets++;
        }
        for (uint16_t i = 0; i < pkt.item_count; i++) {
            const dijun_sp_res_item_t *it = &pkt.u.items[i];
            if (sp_upsert_vote(rx, it->res_id, it->value, it->ttl_ms, now_ms)) {
                changed = true;
            }
        }
    } else if (pkt.msg_type == (uint16_t)DIJUN_SP_MSG_SCENARIO) {
        rx->rx_scenarios++;
        if (sp_apply_scenario(rx, pkt.u.scene, now_ms)) {
            changed = true;
        }
    }

    if (out_changed) {
        *out_changed = changed;
    }
    return true;
}

static struct cmsghdr *sp_cmsg_nxthdr(struct msghdr *mhdr, struct cmsghdr *cm)
{
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wsign-compare"
#elif defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wsign-compare"
#endif
    struct cmsghdr *nxt = CMSG_NXTHDR(mhdr, cm);
#if defined(__clang__)
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
    return nxt;
}

uint32_t dijun_socperf_rx_drain(dijun_socperf_rx_t *rx, uint64_t now_ms,
                                uint32_t max_packets, bool *out_changed)
{
    if (out_changed) {
        *out_changed = false;
    }
    if (!rx || rx->fd < 0) {
        return 0U;
    }
    if (max_packets == 0U || max_packets > DIJUN_SP_RX_MAX_DRAIN_PKTS) {
        max_packets = DIJUN_SP_RX_MAX_DRAIN_PKTS;
    }

    uint32_t drained = 0U;
    bool any_changed = false;

    for (uint32_t i = 0; i < max_packets; i++) {
        uint8_t buf[sizeof(dijun_socperf_pkt_t) + 64U];
        union {
            char buf[CMSG_SPACE(sizeof(struct ucred))];
            struct cmsghdr align;
        } ctrl;
        struct iovec iov;
        iov.iov_base = buf;
        iov.iov_len = sizeof(buf);

        struct msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1U;
        msg.msg_control = ctrl.buf;
        msg.msg_controllen = sizeof(ctrl.buf);

        ssize_t n = recvmsg(rx->fd, &msg, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        drained++;
        if ((msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) != 0) {
            rx->rx_rejected_malformed++;
            continue;
        }

        bool got_cred = false;
        uid_t sender_uid = (uid_t)-1;
        for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm != NULL; cm = sp_cmsg_nxthdr(&msg, cm)) {
            if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_CREDENTIALS &&
                cm->cmsg_len >= CMSG_LEN(sizeof(struct ucred))) {
                struct ucred cred;
                memcpy(&cred, CMSG_DATA(cm), sizeof(cred));
                sender_uid = cred.uid;
                got_cred = true;
                break;
            }
        }
        if (!got_cred) {
            rx->rx_rejected_uid++;
            continue;
        }

        bool ch = false;
        (void)dijun_socperf_rx_ingest_packet(rx, buf, (size_t)n, sender_uid, now_ms, &ch);
        if (ch) {
            any_changed = true;
        }
    }

    if (out_changed) {
        *out_changed = any_changed;
    }
    return drained;
}

static uint64_t sp_max_u64(uint64_t a, uint64_t b)
{
    return (a > b) ? a : b;
}

static uint64_t sp_clamp_u64(uint64_t v, uint64_t cap)
{
    return (v > cap) ? cap : v;
}

bool dijun_socperf_rx_arbitrate(dijun_socperf_rx_t *rx,
                                uint64_t now_ms,
                                int therm_level,
                                int perf_mode,
                                bool screen_on,
                                bool aod_doze_active,
                                dijun_socperf_arb_target_t *out)
{
    if (!out) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    if (!rx) {
        return false;
    }

    /* Hard screen-off / AOD zero-lift invariant */
    if (!screen_on || aod_doze_active) {
        bool cleared = dijun_socperf_rx_clear_active(rx);
        return cleared;
    }

    bool state_changed = false;
    uint64_t earliest_exp = 0ULL;

    /* Expire stale scenario latches independently */
    if (rx->scenario_perf_mode && rx->scenario_perf_expire_ms > 0ULL &&
        now_ms >= rx->scenario_perf_expire_ms) {
        rx->scenario_perf_mode = false;
        rx->scenario_perf_expire_ms = 0ULL;
        state_changed = true;
    }
    if (rx->scenario_camera_mode && rx->scenario_camera_expire_ms > 0ULL &&
        now_ms >= rx->scenario_camera_expire_ms) {
        rx->scenario_camera_mode = false;
        rx->scenario_camera_expire_ms = 0ULL;
        state_changed = true;
    }
    if (rx->scenario_game_mode && rx->scenario_game_expire_ms > 0ULL &&
        now_ms >= rx->scenario_game_expire_ms) {
        rx->scenario_game_mode = false;
        rx->scenario_game_expire_ms = 0ULL;
        state_changed = true;
    }
    sp_refresh_scenario_earliest_exp(rx);
    if (!rx->scenario_perf_mode && !rx->scenario_camera_mode && !rx->scenario_game_mode &&
        rx->scenario_str[0] != '\0') {
        rx->scenario_str[0] = '\0';
    }
    if (rx->scenario_expire_ms > now_ms) {
        earliest_exp = rx->scenario_expire_ms;
    }

    /* Sweep expired resource votes & collect active semantic signals */
    uint64_t req_p0 = 0ULL, req_p2 = 0ULL, req_p4 = 0ULL, req_p8 = 0ULL;
    uint64_t req_gpu = 0ULL, req_ddr = 0ULL, req_l3 = 0ULL, req_npu = 0ULL;
    int req_top_uc = 0, req_fg_uc = 0, req_gfx_uc = 0, req_boost_uc = 0;
    int64_t req_ipa = 0LL;
    bool has_appstart_notify = false;
    bool has_cpu_hyper = false;
    bool has_global_boost = false;
    bool has_therm_hard_limit = false;
    bool has_boost_signal = false;
    uint64_t max_active_ttl = 0ULL;

    for (size_t i = 0; i < DIJUN_SP_RX_MAX_SLOTS; i++) {
        dijun_socperf_vote_t *v = &rx->votes[i];
        if (!v->active) {
            continue;
        }
        if (now_ms >= v->expire_mono_ms) {
            v->active = false;
            rx->rx_expired_votes++;
            state_changed = true;
            continue;
        }
        uint64_t uval = (v->value > 0LL) ? (uint64_t)v->value : 0ULL;
        int uc = sp_clamp_uclamp_val(v->value);
        bool vote_is_boost = false;
        switch (v->res_id) {
        case DIJUN_SP_RES_LIT_CPU_MIN:
            req_p0 = sp_max_u64(req_p0, uval);
            vote_is_boost = true;
            break;
        case DIJUN_SP_RES_MID_CPU_MIN:
            req_p2 = sp_max_u64(req_p2, uval);
            vote_is_boost = true;
            break;
        case DIJUN_SP_RES_BIG_CPU_MIN:
            req_p4 = sp_max_u64(req_p4, uval);
            vote_is_boost = true;
            break;
        case DIJUN_SP_RES_BIG2_CPU_MIN:
            req_p8 = sp_max_u64(req_p8, uval);
            vote_is_boost = true;
            break;
        case DIJUN_SP_RES_GPU_MIN:
            req_gpu = sp_max_u64(req_gpu, uval);
            vote_is_boost = true;
            break;
        case DIJUN_SP_RES_DDR_MIN:
            req_ddr = sp_max_u64(req_ddr, uval);
            vote_is_boost = true;
            break;
        case DIJUN_SP_RES_L3C_MIN:
            req_l3 = sp_max_u64(req_l3, uval);
            vote_is_boost = true;
            break;
        case DIJUN_SP_RES_NPU_MIN:
            req_npu = sp_max_u64(req_npu, uval);
            vote_is_boost = true;
            break;
        case DIJUN_SP_RES_IPA_POWER:
            /* Auxiliary thermal power-budget hint (does not trigger boost standalone) */
            if (v->value > req_ipa) {
                req_ipa = v->value;
            }
            break;
        case DIJUN_SP_RES_UCLAMP_TOP_APP:
        case DIJUN_SP_RES_UCLAMP_TOP_APP_CUST:
            if (uc > req_top_uc) req_top_uc = uc;
            vote_is_boost = (uc > 0);
            break;
        case DIJUN_SP_RES_UCLAMP_FG:
        case DIJUN_SP_RES_UCLAMP_FG_CUST:
            if (uc > req_fg_uc) req_fg_uc = uc;
            vote_is_boost = (uc > 0);
            break;
        case DIJUN_SP_RES_UCLAMP_GRAPHIC:
        case DIJUN_SP_RES_UCLAMP_SELF_RENDER:
        case DIJUN_SP_RES_UCLAMP_GFX_HIGH:
        case DIJUN_SP_RES_UCLAMP_GFX_NORMAL:
        case DIJUN_SP_RES_UCLAMP_GRAPHIC_CUST:
        case DIJUN_SP_RES_UCLAMP_SELF_RENDER_CUST:
        case DIJUN_SP_RES_UCLAMP_GFX_HIGH_CUST:
        case DIJUN_SP_RES_UCLAMP_GFX_NORMAL_CUST:
            if (uc > req_gfx_uc) req_gfx_uc = uc;
            vote_is_boost = (uc > 0);
            break;
        case DIJUN_SP_RES_UCLAMP_BOOST:
        case DIJUN_SP_RES_UCLAMP_BOOST_CUST:
        case DIJUN_SP_RES_UCLAMP_VIP_CUST:
            if (uc > req_boost_uc) req_boost_uc = uc;
            vote_is_boost = (uc > 0);
            break;
        case DIJUN_SP_RES_APPSTART_NOTIFY:
            if (v->value > 0LL) {
                has_appstart_notify = true;
                vote_is_boost = true;
            }
            break;
        case DIJUN_SP_RES_CPU_HYPER_BOOST:
            if (v->value > 100LL) {
                has_cpu_hyper = true;
                vote_is_boost = true;
            }
            break;
        case DIJUN_SP_RES_GLOBAL_BOOST:
            if (v->value >= 110LL) {
                has_global_boost = true;
                vote_is_boost = true;
            }
            break;
        case DIJUN_SP_RES_THERM_HARD_LIMIT:
        case DIJUN_SP_RES_THERM_FORCE_LIMIT:
            if (v->value > 0LL) {
                has_therm_hard_limit = true;
            }
            break;
        default:
            break;
        }
        if (vote_is_boost) {
            has_boost_signal = true;
            if (earliest_exp == 0ULL || v->expire_mono_ms < earliest_exp) {
                earliest_exp = v->expire_mono_ms;
            }
            if (v->ttl_orig_ms > max_active_ttl) {
                max_active_ttl = v->ttl_orig_ms;
            }
        }
    }
    (void)req_npu;

    bool any_scene_latch = (rx->scenario_perf_mode || rx->scenario_camera_mode || rx->scenario_game_mode);
    if (!has_boost_signal && !any_scene_latch) {
        rx->last_therm_clamped = false;
        rx->last_therm_clamp_level = 0;
        if (rx->last_scene != DIJUN_SP_SCENE_NONE) {
            rx->last_scene = DIJUN_SP_SCENE_NONE;
            state_changed = true;
        }
        return state_changed;
    }

    /* Hard thermal CRIT/EMERG or SocPerf hard/force thermal limit cutoff: zero all lifts.
     * Count rx_therm_clamps on genuine clamp entry, severity escalation, or newly arriving
     * packets suppressed under thermal wall (eliminating 50ms idle repoll counter inflation). */
    if (therm_level >= SP_THERM_CRIT || has_therm_hard_limit) {
        int clamp_lvl = (therm_level >= SP_THERM_EMERG) ? 3 : 2;
        out->therm_clamped = true;
        if (!rx->last_therm_clamped || rx->last_therm_clamp_level != clamp_lvl ||
            rx->rx_packets_ok != rx->last_clamped_rx_pkts) {
            rx->rx_therm_clamps++;
            rx->last_therm_clamped = true;
            rx->last_therm_clamp_level = clamp_lvl;
            rx->last_clamped_rx_pkts = rx->rx_packets_ok;
        }
        if (rx->last_scene != DIJUN_SP_SCENE_NONE) {
            rx->last_scene = DIJUN_SP_SCENE_NONE;
            state_changed = true;
        }
        return state_changed;
    }

    /* Semantic classification aligned with real HMOS 7.0.0.130 SP10 socperf_boost_config(_ext).xml:
     *   - GAME:      game/perfMode scenario, or sustained (>12s) heavy GPU/DDR/global_boost/game_mid
     *   - CAMERA:    camera scenario, or heavy DDR>=3608M+IPA (SnapShot/Attach/SuperNight),
     *                or sustained (>2s) GPU>=556.8M+DDR>=2133M+IPA without fling uclamp (SlowMo/IVE)
     *   - APP_START: appstart_notify / cpu_hyper_boost, or short (<=2.5s) global_boost+CPU /
     *                3-cluster launch signature (distinguished from 5s list_fling & 80ms touch_down)
     *   - FLING:     >=800ms inertial scroll/fling/compose uclamp signatures (list_fling 10008,
     *                list_fling_cust 1004, slide_normal 10009, slide_event_normal 10092, status_bar 10034)
     *   - TOUCH_RENDER: short taps, blur, render compose, and light long perf_hint_common (10232) */
    dijun_socperf_scene_t scene = DIJUN_SP_SCENE_TOUCH_RENDER;
    if (rx->scenario_game_mode ||
        (rx->scenario_perf_mode && !rx->scenario_camera_mode) ||
        (max_active_ttl > 12000ULL &&
         (has_global_boost || req_gpu >= SP_O1_GPU_GAME_HZ || req_ddr >= 4200000000ULL ||
          (req_p2 >= 1891200ULL && req_top_uc == 0)))) {
        scene = DIJUN_SP_SCENE_GAME;
    } else if (rx->scenario_camera_mode ||
               (req_ddr >= 3608000000ULL && req_ipa >= 8500LL && max_active_ttl <= 12000ULL) ||
               (req_gpu >= SP_O1_GPU_CAM_HZ && req_ddr >= SP_O1_DDR_FLING_HZ &&
                req_ipa >= 8500LL && req_top_uc < 40 &&
                max_active_ttl > 2000ULL && max_active_ttl <= 12000ULL)) {
        scene = DIJUN_SP_SCENE_CAMERA;
    } else if (has_appstart_notify || has_cpu_hyper ||
               (has_global_boost &&
                (req_p2 >= 1718400ULL || req_p4 >= 2083200ULL || req_p8 >= 2198400ULL) &&
                max_active_ttl <= 2500ULL) ||
               (req_p4 >= 2236800ULL && req_p8 >= 2198400ULL && req_p2 >= 1718400ULL &&
                max_active_ttl >= 300ULL && max_active_ttl <= 2500ULL)) {
        scene = DIJUN_SP_SCENE_APP_START;
    } else if (((req_top_uc >= 30 || req_gfx_uc >= 40) &&
                (req_boost_uc >= 30 || req_fg_uc >= 20 || req_top_uc >= 40) &&
                max_active_ttl >= 800ULL)) {
        scene = DIJUN_SP_SCENE_FLING;
    } else {
        scene = DIJUN_SP_SCENE_TOUCH_RENDER;
    }

    /* Respect user PowerSave mode: downgrade aggressive GAME lift to FLING */
    if (perf_mode == SP_MODE_POWERSAVE && scene == DIJUN_SP_SCENE_GAME) {
        scene = DIJUN_SP_SCENE_FLING;
    }

    /* Synthesize bounded floor targets per semantic profile */
    switch (scene) {
    case DIJUN_SP_SCENE_GAME:
        out->cpu_min_khz[0] = SP_O1_P0_FLOOR_KHZ;
        out->cpu_min_khz[1] = sp_clamp_u64(sp_max_u64(SP_O1_P2_FLING_KHZ, req_p2), SP_O1_P2_CAP_KHZ);
        out->cpu_min_khz[2] = sp_clamp_u64(sp_max_u64(SP_O1_P4_START_KHZ, req_p4), SP_O1_P4_CAP_KHZ);
        out->cpu_min_khz[3] = sp_clamp_u64(sp_max_u64(SP_O1_P8_START_KHZ, req_p8), SP_O1_P8_CAP_KHZ);
        out->gpu_min_hz = sp_clamp_u64(sp_max_u64(SP_O1_GPU_GAME_HZ, req_gpu), SP_O1_GPU_CAP_HZ);
        out->ddr_min_hz = sp_clamp_u64(sp_max_u64(SP_O1_DDR_CAM_HZ, req_ddr), SP_O1_DDR_CAP_HZ);
        out->l3_min_pct = 75U;
        out->top_uclamp_min = 60;
        out->fg_uclamp_min = 25;
        break;

    case DIJUN_SP_SCENE_CAMERA:
        out->cpu_min_khz[0] = SP_O1_P0_BOOST_KHZ;
        out->cpu_min_khz[1] = SP_O1_P2_CAP_KHZ;
        out->cpu_min_khz[2] = sp_clamp_u64(sp_max_u64(SP_O1_P4_CAM_KHZ, req_p4), SP_O1_P4_CAP_KHZ);
        out->cpu_min_khz[3] = sp_clamp_u64(sp_max_u64(SP_O1_P8_CAM_KHZ, req_p8), SP_O1_P8_CAP_KHZ);
        out->gpu_min_hz = sp_clamp_u64(sp_max_u64(SP_O1_GPU_CAM_HZ, req_gpu), SP_O1_GPU_CAP_HZ);
        out->ddr_min_hz = sp_clamp_u64(sp_max_u64(SP_O1_DDR_CAM_HZ, req_ddr), SP_O1_DDR_CAP_HZ);
        out->l3_min_pct = 70U;
        out->top_uclamp_min = 45;
        out->fg_uclamp_min = 20;
        break;

    case DIJUN_SP_SCENE_APP_START:
        out->cpu_min_khz[0] = SP_O1_P0_BOOST_KHZ;
        out->cpu_min_khz[1] = sp_clamp_u64(sp_max_u64(SP_O1_P2_START_KHZ, req_p2), SP_O1_P2_CAP_KHZ);
        out->cpu_min_khz[2] = sp_clamp_u64(sp_max_u64(SP_O1_P4_START_KHZ, req_p4), SP_O1_P4_CAP_KHZ);
        out->cpu_min_khz[3] = sp_clamp_u64(sp_max_u64(SP_O1_P8_START_KHZ, req_p8), SP_O1_P8_CAP_KHZ);
        out->gpu_min_hz = sp_clamp_u64(sp_max_u64(SP_O1_GPU_FLING_HZ, req_gpu), SP_O1_GPU_CAP_HZ);
        out->ddr_min_hz = sp_clamp_u64(sp_max_u64(SP_O1_DDR_START_HZ, req_ddr), SP_O1_DDR_CAP_HZ);
        out->l3_min_pct = 65U;
        out->top_uclamp_min = 55;
        out->fg_uclamp_min = 20;
        break;

    case DIJUN_SP_SCENE_FLING:
        out->cpu_min_khz[0] = SP_O1_P0_FLOOR_KHZ;
        out->cpu_min_khz[1] = sp_clamp_u64(sp_max_u64(SP_O1_P2_FLING_KHZ, req_p2), SP_O1_P2_CAP_KHZ);
        out->cpu_min_khz[2] = sp_clamp_u64(sp_max_u64(SP_O1_P4_FLING_KHZ, req_p4), SP_O1_P4_CAP_KHZ);
        out->cpu_min_khz[3] = SP_O1_P8_FLING_KHZ;
        out->gpu_min_hz = sp_clamp_u64(sp_max_u64(SP_O1_GPU_FLING_HZ, req_gpu), SP_O1_GPU_CAP_HZ);
        out->ddr_min_hz = sp_clamp_u64(sp_max_u64(SP_O1_DDR_FLING_HZ, req_ddr), SP_O1_DDR_CAP_HZ);
        out->l3_min_pct = 50U;
        out->top_uclamp_min = (req_top_uc > 40) ? 45 : 40;
        out->fg_uclamp_min = (req_fg_uc > 20) ? 25 : 20;
        break;

    case DIJUN_SP_SCENE_TOUCH_RENDER:
    default: {
        bool light_long_uclamp_only = (max_active_ttl > 12000ULL &&
                                       req_p0 == 0ULL && req_p2 == 0ULL && req_p4 == 0ULL && req_p8 == 0ULL &&
                                       req_gpu == 0ULL && req_ddr == 0ULL && req_l3 == 0ULL);
        out->cpu_min_khz[0] = sp_clamp_u64(sp_max_u64(SP_O1_P0_FLOOR_KHZ, req_p0), SP_O1_P0_CAP_KHZ);
        if (light_long_uclamp_only) {
            out->cpu_min_khz[1] = 0ULL;
            out->cpu_min_khz[2] = 0ULL;
            out->cpu_min_khz[3] = 0ULL;
            out->gpu_min_hz = 0ULL;
            out->ddr_min_hz = 0ULL;
            out->l3_min_pct = 0U;
            out->top_uclamp_min = (req_top_uc > 0 && req_top_uc < 25) ? req_top_uc :
                                  ((req_top_uc > 0 || req_gfx_uc > 0 || req_boost_uc > 0) ? 20 : 0);
            out->fg_uclamp_min = (req_fg_uc > 0) ? ((req_fg_uc < 15) ? req_fg_uc : 15) : 0;
        } else {
            out->cpu_min_khz[1] = (req_p2 > 0ULL) ? sp_clamp_u64(req_p2, SP_O1_P2_CAP_KHZ) : SP_O1_P2_TOUCH_KHZ;
            out->cpu_min_khz[2] = (req_p4 > 0ULL) ? sp_clamp_u64(req_p4, SP_O1_P4_CAP_KHZ) : SP_O1_P4_TOUCH_KHZ;
            out->cpu_min_khz[3] = 0ULL;
            out->gpu_min_hz = (req_gpu > 0ULL) ? sp_clamp_u64(req_gpu, SP_O1_GPU_FLING_HZ) : 0ULL;
            out->ddr_min_hz = (req_ddr > 0ULL) ? sp_clamp_u64(req_ddr, SP_O1_DDR_START_HZ) : SP_O1_DDR_TOUCH_HZ;
            out->l3_min_pct = (req_l3 > 0ULL) ? 45U : 35U;
            out->top_uclamp_min = (req_top_uc > 0 || req_gfx_uc > 0) ? 30 : 25;
            out->fg_uclamp_min = (req_fg_uc > 0) ? 15 : 10;
        }
        break;
    }
    }

    /* Thermal WARN attenuation: disable prime X925 lift, cap uclamp & GPU/DDR floors */
    if (therm_level == SP_THERM_WARN) {
        out->therm_clamped = true;
        if (!rx->last_therm_clamped || rx->last_therm_clamp_level != 1 ||
            rx->rx_packets_ok != rx->last_clamped_rx_pkts) {
            rx->rx_therm_clamps++;
            rx->last_therm_clamped = true;
            rx->last_therm_clamp_level = 1;
            rx->last_clamped_rx_pkts = rx->rx_packets_ok;
        }
        out->cpu_min_khz[2] = sp_clamp_u64(out->cpu_min_khz[2], SP_O1_P4_FLING_KHZ);
        out->cpu_min_khz[3] = 0ULL;
        out->gpu_min_hz = sp_clamp_u64(out->gpu_min_hz, SP_O1_GPU_TOUCH_HZ);
        out->ddr_min_hz = sp_clamp_u64(out->ddr_min_hz, SP_O1_DDR_FLING_HZ);
        if (out->l3_min_pct > 40U) out->l3_min_pct = 40U;
        if (out->top_uclamp_min > 30) out->top_uclamp_min = 30;
        if (out->fg_uclamp_min > 15) out->fg_uclamp_min = 15;
    } else {
        rx->last_therm_clamped = false;
        rx->last_therm_clamp_level = 0;
    }

    /* PowerSave attenuation: never force X925 lift or aggressive uclamp */
    if (perf_mode == SP_MODE_POWERSAVE) {
        out->cpu_min_khz[0] = sp_clamp_u64(out->cpu_min_khz[0], SP_O1_P0_FLOOR_KHZ);
        out->cpu_min_khz[1] = sp_clamp_u64(out->cpu_min_khz[1], SP_O1_P2_TOUCH_KHZ);
        out->cpu_min_khz[2] = sp_clamp_u64(out->cpu_min_khz[2], SP_O1_P4_FLING_KHZ);
        out->cpu_min_khz[3] = 0ULL;
        out->gpu_min_hz = sp_clamp_u64(out->gpu_min_hz, SP_O1_GPU_TOUCH_HZ);
        out->ddr_min_hz = sp_clamp_u64(out->ddr_min_hz, SP_O1_DDR_TOUCH_HZ);
        if (out->l3_min_pct > 30U) out->l3_min_pct = 30U;
        if (out->top_uclamp_min > 20) out->top_uclamp_min = 20;
        if (out->fg_uclamp_min > 10) out->fg_uclamp_min = 10;
    }

    out->active = true;
    out->scene = scene;
    out->keep_interaction = true;
    out->next_expire_ms = earliest_exp;

    if (rx->last_scene != scene) {
        rx->last_scene = scene;
        state_changed = true;
    }
    return state_changed;
}
