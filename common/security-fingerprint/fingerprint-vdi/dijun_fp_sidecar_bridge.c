/* SPDX-License-Identifier: Apache-2.0
 * dijun_fp_sidecar_bridge.c - Goodix Ultrasonic Fingerprint Sidecar Bridge
 *
 * Security-Hardened Biometric Bridge (P0-1 Root-Cause Eradication + W44 mfp-daemon Engine 1):
 *   1. Completely eradicates software HMAC ridge derivation (derive_hw_acoustic_sample_id &
 *      derive_sample_digest REMOVED) and rejects ALL synthetic finger_sample_id != 0ULL
 *      as well as DIJUN_FP_CMD_SIM_FINGER_SAMPLE.
 *   2. Connects to real OS4 Goodix ultrasonic hardware via dual-engine goodix_us_hal_client:
 *        - Engine 1: mfp-daemon AIDL V4 (IFingerprint/default -> ISession + BnSessionCallback)
 *        - Engine 2: Direct /odm/lib64/hw/fingerprint.goodix_us.so HMI (only if mfp-daemon absent)
 *   3. W44 Netlink 29 & mi_fp IRQ Non-Interference:
 *        - Unicast netlink bind sets nl_groups = 0u (fixes W43 nl_groups = 1u -EPERM).
 *        - When Engine 1 (DIJUN_FP_HW_READY_MFP_AIDL) or mfp-daemon PID > 1 is online,
 *          skips bridge netlink 29 bind (preserving mfp-daemon/libgf_hal.so unicast pid in
 *          fp_netlink.c:68) and skips open+close of /dev/xiaomi-fp (avoiding refcount-less
 *          free_irq in fp_driver.c:1054).
 *   4. Fail-Closed security guarantee:
 *        - OnResult(0) is NEVER emitted unless the real hardware callback delivers
 *          DIJUN_GHAL_EVT_AUTH_SUCCEEDED with a non-zero hardware fid mapped to an
 *          allowed enrolled template AND a non-zero 69-byte MiTEE HardwareAuthToken.
 *        - If no real hardware HAL/TA session is online, every Enroll / Authenticate / Identify
 *          touch trigger strictly returns failure (OnTip(6) + OnTip(10001, authResult=1) +
 *          OnResult(1)), preserving 6-digit PIN unlock and userauth_db.bin 100% intact.
 *   5. Strictly enforces ZERO forbidden block/char opens, ZERO OLED HBM spot (oled_hbm_spot == 0),
 *      ZERO fchmod(), ZERO abort().
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_fp_sidecar_bridge.h"
#include "dijun_fp_crypto.h"
#include "../../display-vdi/src/composer_vdi/dijun_fod_early_preon.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/netlink.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define DIJUN_MAX_FP_TEMPLATES    5
#define DIJUN_FP_MAX_CLIENTS      16
#define DIJUN_FP_MAX_ATTEMPTS     5
#define DIJUN_FP_STATE_MAGIC      0x444A4650u /* "DJFP" */
#define DIJUN_FP_STATE_VERSION    2u          /* v2: real hw_fid only; purges v1 fake digests */
#define DIJUN_FP_LOCKOUT_MS       30000
#define DIJUN_FP_HAT_REPLAY_RING  128u

/* Stage S4-W1: Canonical MiTEE payment arbitration state & control paths */
#define DIJUN_MPAY_DEFAULT_STATE_DIR     "/data/vendor/dijun_mitee_pay/state"
#define DIJUN_MPAY_DEFAULT_PIN_STATE_DIR "/data/vendor/dijun_mitee_pay/pin_state"
#define DIJUN_MPAY_DEFAULT_HOST_CTL_SOCK "/data/vendor/dijun_mitee_pay/host_ctl.sock"
#define DIJUN_MPAY_WIRE_MAGIC            0x5941504Du
#define DIJUN_MPAY_WIRE_VERSION          1u
#define DIJUN_MPAY_OP_HOST_PREEMPT       0x0040u
#define DIJUN_MPAY_FLAG_REQ_HOST_ONLY    ((1u << 0) | (1u << 2))
#define DIJUN_MPAY_REVOKE_DISPLAY_OFF    4u
#define DIJUN_MPAY_REVOKE_HOST_LOCKED    5u
#define DIJUN_MPAY_REVOKE_HOST_FP_PREEMPT 6u

/* Verified mi_fp.ko ioctls from xiaomi-modules/fingerprint/mi_fp/fp_driver.h */
#define MI_FP_IOC_ENABLE_IRQ      _IO(DIJUN_MI_FP_IOC_MAGIC, 3)
#define MI_FP_IOC_GET_FW_INFO     _IOR(DIJUN_MI_FP_IOC_MAGIC, 11, uint8_t)

struct fp_template_rec {
    bool     valid;
    uint32_t user_id;
    uint32_t hw_fid;
    uint64_t template_id;
};

struct fp_active_op {
    bool     active;
    int      owner_fd;
    uint16_t op_kind;
    uint64_t schedule_id;
    uint64_t challenge;
    uint64_t ta_expected_challenge;
    uint32_t user_id;
    uint32_t total_steps;
    uint32_t initial_hw_rem;
    uint32_t template_count;
    uint64_t template_ids[8];
};

struct fp_persist_rec_v2 {
    uint8_t  valid;
    uint8_t  pad[3];
    uint32_t user_id;
    uint32_t hw_fid;
    uint32_t reserved;
    uint64_t template_id;
} __attribute__((packed));

struct fp_persist_blob_v2 {
    uint32_t magic;
    uint32_t version;
    uint64_t next_fp_tid;
    uint8_t  hmac_key[32];
    uint8_t  pub_key[32];
    int32_t  remain_attempts;
    int32_t  lockout_ms;
    uint32_t templates_locked;
    struct fp_persist_rec_v2 tmpls[DIJUN_MAX_FP_TEMPLATES];
    uint8_t  mac[32];
} __attribute__((packed));

struct fp_wd_recover_job {
    struct dijun_fp_bridge  *b;
    struct dijun_goodix_hal *hal;
    uint64_t                 op_gen;
    uint64_t                 sched_id;
    uint64_t                 chal;
    uint64_t                 elapsed_ms;
    uint32_t                 uid;
    uint32_t                 stage; /* 1 = cancel->reauth, 2 = reset_session->reauth */
};

/* Deferred HAL calls executed on serialized hal_work_th OUTSIDE b->mu so blocking Binder IPC
 * never stalls bridge_event_loop RPC dispatch (e.g. concurrent GetProperty calls). */
#define DIJUN_FP_HAL_Q_CAP 32u

enum deferred_hal_action {
    DEF_HAL_NONE = 0,
    DEF_HAL_ENROLL,
    DEF_HAL_AUTH,
    DEF_HAL_CANCEL,
    DEF_HAL_REMOVE,
    DEF_HAL_RESET_LOCKOUT,
    DEF_HAL_PTR_DOWN,
    DEF_HAL_PTR_UP,
    DEF_HAL_SCREEN_STATE,
};

struct deferred_hal_call {
    enum deferred_hal_action act;
    bool     need_reprobe;
    bool     auto_reset_lockout;
    bool     replay_ptr_down;
    bool     need_ptr_up;
    bool     need_revoke_chal;
    bool     pre_revoke_chal;
    bool     screen_on;
    bool     ptr_down_prewarm;
    bool     from_lpwg;
    bool     early_1022_restart;
    uint32_t uid;
    uint32_t tcnt;
    uint64_t chal_or_op;
    uint64_t sched_id;
    uint64_t op_gen;
    uint8_t  key[32];
    uint32_t fids[8];
    uint32_t fid_cnt;
    int32_t  px;
    int32_t  py;
    uint32_t minor;
    uint32_t major;
    uint32_t mpay_preempt_reason;
    char     mpay_ctl_sock[108];
};

struct dijun_fp_bridge {
    struct dijun_fp_bridge_cfg cfg;
    char sock_path[128];
    char state_dir[256];
    char fp_dev_path[128];
    char fingerdown_path[192];
    char sensor_info_json[256];

    int listen_fd;
    int wake_pipe[2];
    int fp_dev_fd;
    int nl_fd;
    int pending_close_nl_fd;
    int client_fds[DIJUN_FP_MAX_CLIENTS];
    uint32_t client_uids[DIJUN_FP_MAX_CLIENTS];
    int32_t  client_pids[DIJUN_FP_MAX_CLIENTS];

    struct dijun_goodix_hal *hal;
    uint32_t                 hal_users;
    uint64_t                 hal_gen;
    uint64_t                 op_gen;
    bool                     pending_cb_cancel_hal;
    bool                     pending_cb_revoke_chal;
    bool                     pending_cb_disarm_fod;
    bool                     pending_cb_rearm_fod_ext;
    uint64_t                 pending_cb_hal_gen;
    uint64_t                 pending_cb_op_gen;
    uint32_t                 auth_hal_idle_rearms;

    pthread_mutex_t mu;
    pthread_cond_t  hal_drain_cv;
    pthread_t       loop_th;
    bool            running;
    bool            stop_flag;

    /* R8-r8 H6-4: Dedicated serialized worker for blocking HAL Binder IPC / reprobe / cleanup */
    pthread_t                hal_work_th;
    pthread_cond_t           hal_work_cv;
    bool                     hal_work_running;
    struct deferred_hal_call hal_q[DIJUN_FP_HAL_Q_CAP];
    uint32_t                 hal_q_head;
    uint32_t                 hal_q_count;
    bool                     hal_reprobe_queued;
    bool                     hal_reprobe_force;
    bool                     hal_cleanup_queued;
    bool                     hal_alive_check_queued;
    uint64_t                 last_hal_alive_check_ms;
    bool                     pending_q_cancel_hal;
    bool                     pending_q_cancel_ptr_up;
    bool                     pending_q_cancel_revoke;
    uint64_t                 pending_q_cancel_hal_gen;
    uint64_t                 pending_q_cancel_op_gen;
    bool                     pending_q_ptr_up;
    uint64_t                 hal_dispatched_op_gen;

    /* Hardware probe telemetry */
    uint32_t mfp_aidl_ready;
    uint32_t mi_fp_dev_ready;
    uint32_t netlink_ready;
    uint32_t fingerdown_sysfs_ready;
    uint32_t netlink_irq_count;
    uint32_t fw_info_byte;

    /* Real hardware template mappings & lockout state */
    uint8_t  hmac_key[32];
    uint8_t  pub_key[32];
    uint64_t next_fp_tid;
    int32_t  remain_attempts;
    int32_t  lockout_ms;
    uint64_t lockout_until_ms;
    int32_t  screen_state;
    uint32_t templates_locked;
    char     last_enroll_progress[96];
    struct fp_template_rec tmpls[DIJUN_MAX_FP_TEMPLATES];
    struct fp_active_op    op;

    /* Touch press & >= 400ms long-press shortcut wheel state */
    bool     finger_down;
    bool     hal_ptr_down_sent;
    bool     hal_ptr_down_hw_active;
    bool     long_press_emitted;
    bool     press_uses_synthetic_ts;
    bool     hw_lockout_dirty;
    uint64_t press_down_ms;
    int32_t  last_touch_x;
    int32_t  last_touch_y;
    uint32_t last_touch_minor;
    uint32_t last_touch_major;
    bool     last_touch_from_lpwg;
    uint64_t last_matched_tid;
    uint32_t long_press_threshold_ms;
    uint32_t wheel_trigger_count;
    int      last_sysfs_fingerdown;

    /* Delayed mfp-daemon startup reprobe state */
    uint64_t last_hw_reprobe_ms;
    uint32_t reprobe_cooldown_ms;

    /* dual-mode blind unlock / power-save & anti-replay ring */
    char     fp_mode_conf_path[192];
    char     battery_cap_path[192];
    int32_t  low_bat_cutoff_pct;
    int32_t  blind_mode_override; /* -1 = read fp_mode.conf, 0 = force off, 1 = force on */
    uint8_t  seen_ta_hat_hashes[DIJUN_FP_HAT_REPLAY_RING][32];
    uint32_t seen_ta_hat_head;
    uint32_t seen_ta_hat_cnt;

    /* MOD08 read-only enroll_active contract & SO_PEERCRED denial audit */
    int      enroll_active_written; /* -1=uninit, 0=inactive, 1=active */
    uint64_t enroll_active_since_ms;
    uint64_t enroll_active_timeout_ms;
    bool     enroll_active_timed_out;
    uint32_t peer_deny_count;

    /* R2 Track 3: bound socket inode guard against external world-writable mode drift */
    ino_t    bound_sock_ino;
    uint64_t last_sock_perm_check_ms;

    /* R3.1-E1: Immutable snapshot of diag mirror path resolved once at bridge_create() */
    char     diag_mirror_path[320];

    /* R3.2-B Stage B: Defer post-enroll revokeChallenge + fod_disarm_idle until finger lifts
     * and settles so Goodix TA completes onEnrollSaveTemplateEnd/onEnrollStop cleanly. */
    bool     pending_post_enroll_cleanup;
    uint64_t post_enroll_hal_gen;
    uint64_t post_enroll_op_gen;
    uint64_t post_enroll_done_ms;
    uint64_t post_enroll_lift_ms;
    uint32_t post_enroll_settle_ms;
    uint32_t post_enroll_max_wait_ms;

    /* R3.2-B Stage B + R8-r5: Detect wedged Goodix TA missing code=1021 (hal_workmode) on
     * authenticate and run two-stage async recovery (stage 1: cancel->reauth, stage 2:
     * bounded ISession close+createSession reset->reauth) off bridge_event_loop with
     * op_gen-scoped onError(5) suppression during the watchdog cancel window. */
    bool     auth_workmode_seen;
    bool     auth_workmode_wd_armed;
    bool     auth_workmode_wd_explicit;
    bool     post_enroll_first_auth;
    uint64_t auth_workmode_started_ms;
    uint64_t auth_workmode_op_gen;
    uint64_t auth_workmode_sched_id;
    uint64_t auth_workmode_chal;
    uint32_t auth_workmode_uid;
    uint32_t auth_workmode_retry_cnt;
    uint32_t auth_workmode_watchdog_ms;
    uint32_t auth_workmode_cur_timeout_ms;
    bool     auth_press_1022_active;
    bool     auth_workmode_press_deferred;
    uint64_t auth_press_1022_ms;
    /* b000041 P2-1: Track pre-auth LPWG hal_acquired(1022) arrival for replay=1 stale-capture recovery */
    bool     early_1022_seen;
    uint64_t early_1022_ms;
    pthread_t wd_th;
    bool     wd_th_exists;
    bool     wd_recovering;
    uint64_t wd_recovering_op_gen;
    bool     wd_suppress_cancel_err;
    uint64_t wd_suppress_until_ms;
    bool     wd_err5_suppressed;
    bool     wd_pending_cancel;
    bool     wd_pending_cancel_ptr_up;
    bool     wd_pending_cancel_revoke;
    bool     wd_pending_screen_state;
    bool     wd_pending_screen_on;
    struct fp_wd_recover_job wd_job;

    /* Stage S4-W1: MiTEE payment preemption & PIN-unlock state (zero fchmod) */
    char     mpay_state_dir[192];
    char     mpay_pin_state_dir[192];
    char     mpay_host_ctl_sock[108];
    char     mpay_boot_id[40];
    bool     mpay_host_unlocked;
    bool     mpay_host_fp_busy;
    bool     mpay_allow_soter_zero_op_fallback;
    bool     mpay_state_synced;
    bool     mpay_boot_id_published;
    dev_t    mpay_state_dir_dev;
    ino_t    mpay_state_dir_ino;
    uint64_t mpay_last_screen_off_boot_ms;
    uint32_t mpay_tmp_seq;
    uint32_t mpay_preempt_req_seq;

    /* Root Cause C: boot-bound lockout persistence & verified PIN-unlock lockout reset */
    uint64_t lockout_set_boot_ms;
    uint64_t last_consumed_pin_unlock_ms;
    bool     pending_pin_reset_lockout;
    uint32_t pending_pin_reset_uid;

    /* R11: Zero-AVC shared-page futex publisher for auth_succeeded -> early PRE_ON */
    struct dijun_fod_early_preon_page *early_preon_page;
    uint32_t early_preon_published_cnt;
    bool     early_preon_spec_active;
    uint64_t early_preon_spec_op_gen;
    uint64_t early_preon_spec_sched_id;

    /* Root Cause A: Fail-Closed authoritative template reconciliation */
    bool     state_clean_or_loaded;
    bool     auth_tmpls_valid;
    uint32_t auth_tmpl_count;
    uint64_t auth_tmpl_ids[8];
    bool     ta_enum_valid;
    uint32_t ta_enum_count;
    uint32_t ta_enum_fids[16];
    uint32_t pending_orphan_remove_cnt;
    uint32_t pending_orphan_remove_fids[8];

    /* R8-r9 Lane E: Lock-ordered dirty-tracked async state persistence & mpay host_unlocked sync.
     * Strict lock DAG: b->mu -> {state_io_mu, mpay_io_mu} -> g_fp_sock_umask_mu.
     * state_io_mu and mpay_io_mu are separate so SCREEN_OFF (<25ms SLA) never waits on fsync(). */
    pthread_mutex_t state_io_mu;
    pthread_mutex_t mpay_io_mu;
    uint64_t        state_save_published_gen; /* write under b->mu (RELEASE); read via __atomic */
    uint64_t        state_persisted_gen;      /* guarded by b->mu */
    bool            state_persisted_valid;    /* guarded by b->mu */
    bool            state_save_dirty;         /* guarded by b->mu */
    bool            persisted_lockout_marker_active; /* guarded by b->mu */
    bool            mpay_host_unlocked_dirty; /* guarded by b->mu */
    uint64_t        mpay_unlocked_published_gen; /* write under b->mu (RELEASE); read via __atomic */
    uint64_t        mpay_unlocked_persisted_gen; /* guarded by b->mu */
    uint64_t        state_save_writes;        /* guarded by b->mu */
    uint64_t        state_save_skips_clean;   /* guarded by b->mu */
    uint64_t        state_save_async_writes;  /* guarded by b->mu */
};

extern int dijun_goodix_hal_copy_enroll_diag(struct dijun_goodix_hal *h, char *out, size_t cap);

static uint64_t bswap64_u64(uint64_t x)
{
    return ((x & 0x00000000000000FFULL) << 56) |
           ((x & 0x000000000000FF00ULL) << 40) |
           ((x & 0x0000000000FF0000ULL) << 24) |
           ((x & 0x00000000FF000000ULL) << 8)  |
           ((x & 0x000000FF00000000ULL) >> 8)  |
           ((x & 0x0000FF0000000000ULL) >> 24) |
           ((x & 0x00FF000000000000ULL) >> 40) |
           ((x & 0xFF00000000000000ULL) >> 56);
}

static int read_small_int_file(const char *path, int32_t *out_val)
{
    if (!path || !path[0] || !out_val) {
        return -EINVAL;
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return -errno;
    }
    char buf[64];
    ssize_t n = read(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (n <= 0) {
        return -EIO;
    }
    buf[n] = '\0';
    char *endp = NULL;
    long v = strtol(buf, &endp, 10);
    if (endp == buf) {
        return -EINVAL;
    }
    *out_val = (int32_t)v;
    return 0;
}

int dijun_fp_eval_mode_conf(const char *conf_path,
                            const char *bat_cap_path,
                            int32_t default_cutoff_pct,
                            struct dijun_fp_mode_state *out_state)
{
    if (!out_state) {
        return -EINVAL;
    }
    memset(out_state, 0, sizeof(*out_state));
    out_state->configured_blind_unlock = 1;
    out_state->low_bat_cutoff_pct      = (default_cutoff_pct >= 0 && default_cutoff_pct <= 80)
                                         ? default_cutoff_pct
                                         : DIJUN_FP_LOW_BAT_CUTOFF_PCT;
    out_state->haptic_ms               = DIJUN_FP_HAPTIC_DEFAULT_MS;
    out_state->battery_soc_pct         = -1;

    if (conf_path && conf_path[0]) {
        int fd = open(conf_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        if (fd >= 0) {
            struct stat sb;
            char buf[4096];
            size_t off = 0u;
            bool ok = (fstat(fd, &sb) == 0 && S_ISREG(sb.st_mode));
            while (ok && off < sizeof(buf) - 1u) {
                ssize_t n = read(fd, buf + off, sizeof(buf) - 1u - off);
                if (n < 0) {
                    if (errno == EINTR) continue;
                    ok = false;
                    break;
                }
                if (n == 0) break;
                off += (size_t)n;
            }
            close(fd);
            if (ok && off > 0u && memchr(buf, '\0', off) == NULL) {
                buf[off] = '\0';
                const char *p = buf;
                while (*p) {
                    const char *eol = strchr(p, '\n');
                    size_t len = eol ? (size_t)(eol - p) : strlen(p);
                    char line[256];
                    if (len >= sizeof(line)) len = sizeof(line) - 1u;
                    memcpy(line, p, len);
                    line[len] = '\0';
                    const char *s = line;
                    while (*s == ' ' || *s == '\t') s++;
                    if (*s != '#' && *s != '\0') {
                        if (strncmp(s, "blind_unlock=", 13) == 0) {
                            char *ep = NULL; errno = 0;
                            long v = strtol(s + 13, &ep, 10);
                            if (errno != ERANGE && ep != s + 13) {
                                out_state->configured_blind_unlock = (v != 0L) ? 1 : 0;
                            }
                        } else if (strncmp(s, "low_bat_cutoff_pct=", 19) == 0) {
                            char *ep = NULL; errno = 0;
                            long c = strtol(s + 19, &ep, 10);
                            if (errno != ERANGE && ep != s + 19 && c >= 0L && c <= 80L) {
                                out_state->low_bat_cutoff_pct = (int32_t)c;
                            }
                        } else if (strncmp(s, "haptic_ms=", 10) == 0) {
                            char *ep = NULL; errno = 0;
                            long h = strtol(s + 10, &ep, 10);
                            if (errno != ERANGE && ep != s + 10 && h >= 0L && h <= 40L) {
                                out_state->haptic_ms = (int32_t)h;
                            }
                        }
                    }
                    if (!eol) break;
                    p = eol + 1;
                }
            }
        }
    }

    int32_t soc = -1;
    if (bat_cap_path && bat_cap_path[0] && read_small_int_file(bat_cap_path, &soc) == 0) {
        if (soc >= 0 && soc <= 100) {
            out_state->battery_soc_pct = soc;
        }
    }

    bool soc_ok = (out_state->low_bat_cutoff_pct <= 0) ||
                  (out_state->battery_soc_pct < 0) ||
                  (out_state->battery_soc_pct >= out_state->low_bat_cutoff_pct);
    out_state->effective_blind_unlock = (out_state->configured_blind_unlock != 0) && soc_ok;
    return 0;
}

static bool is_blind_unlock_effective_locked(const struct dijun_fp_bridge *b,
                                             struct dijun_fp_mode_state *out_st)
{
    struct dijun_fp_mode_state st;
    (void)dijun_fp_eval_mode_conf(b->fp_mode_conf_path, b->battery_cap_path,
                                  b->low_bat_cutoff_pct, &st);
    if (b->blind_mode_override == 0) {
        st.configured_blind_unlock = 0;
        st.effective_blind_unlock  = false;
    } else if (b->blind_mode_override == 1) {
        st.configured_blind_unlock = 1;
        bool soc_ok = (st.low_bat_cutoff_pct <= 0) ||
                      (st.battery_soc_pct < 0) ||
                      (st.battery_soc_pct >= st.low_bat_cutoff_pct);
        st.effective_blind_unlock = soc_ok;
    }
    if (out_st) {
        *out_st = st;
    }
    return st.effective_blind_unlock;
}

#ifdef DIJUN_HOST_TEST_BUILD
static uint64_t g_fp_test_clock_offset_ms = 0ULL;

void dijun_fp_bridge_test_set_clock_offset_ms(uint64_t offset_ms)
{
    __atomic_store_n(&g_fp_test_clock_offset_ms, offset_ms, __ATOMIC_RELEASE);
}
#endif

static uint64_t mono_ms_now(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    uint64_t now = (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
#ifdef DIJUN_HOST_TEST_BUILD
    now += __atomic_load_n(&g_fp_test_clock_offset_ms, __ATOMIC_ACQUIRE);
#endif
    return now;
}

static void wipe_bytes(void *p, size_t n)
{
    volatile uint8_t *vp = (volatile uint8_t *)p;
    for (size_t i = 0; i < n; ++i) {
        vp[i] = 0u;
    }
}

static bool has_nonzero_bytes(const uint8_t *p, size_t n)
{
    uint8_t acc = 0u;
    for (size_t i = 0; i < n; ++i) {
        acc |= p[i];
    }
    return acc != 0u;
}

#ifndef DIJUN_FP_SIDECAR_DIAG_MIRROR_DEFAULT
#define DIJUN_FP_SIDECAR_DIAG_MIRROR_DEFAULT "/data/vendor/dijun/fp_sidecar_diag.log"
#endif

static pthread_mutex_t g_fp_diag_rot_mu   = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_fp_sock_umask_mu = PTHREAD_MUTEX_INITIALIZER;

/* R11: Open/create /data/vendor/dijun/fod_early_preon.mmap strictly under
 * g_fp_sock_umask_mu + umask(0022) (obeys lock DAG: b->mu -> g_fp_sock_umask_mu)
 * so concurrent umask(0077)/umask(0007) socket binds NEVER create a 0600/0640 file
 * that permanently locks out non-root composer_host with EACCES. */
static struct dijun_fod_early_preon_page *fp_bridge_open_early_preon_page(void)
{
    const char *epath = dijun_fod_early_preon_resolve_path(
        NULL,
#ifdef DIJUN_HOST_TEST_BUILD
        0
#else
        1
#endif
    );
    if (epath == NULL) {
        return NULL;
    }
    pthread_mutex_lock(&g_fp_sock_umask_mu);
    mode_t old_um = umask(0022);
    struct dijun_fod_early_preon_page *page = dijun_fod_early_preon_open_rw(epath);
    (void)umask(old_um);
    pthread_mutex_unlock(&g_fp_sock_umask_mu);
    return page;
}

static int diag_open_with_umask(const char *path, mode_t file_mode, mode_t temp_umask)
{
    pthread_mutex_lock(&g_fp_sock_umask_mu);
    mode_t old_um = umask(temp_umask);
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, file_mode);
    int err = errno;
    (void)umask(old_um);
    pthread_mutex_unlock(&g_fp_sock_umask_mu);
    if (fd < 0) {
        errno = err;
    }
    return fd;
}

static void diag_append_safe(const char *path, mode_t file_mode, mode_t temp_umask,
                             const char *line, size_t len)
{
    if (!path || !path[0] || !line || len == 0u) {
        return;
    }
    int fd = diag_open_with_umask(path, file_mode, temp_umask);
    if (fd < 0) {
        return;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return;
    }
    const off_t kMaxBytes = 256 * 1024;
    if (st.st_size >= kMaxBytes || (st.st_size > 0 && st.st_size + (off_t)len > kMaxBytes)) {
        dev_t orig_dev = st.st_dev;
        ino_t orig_ino = st.st_ino;
        close(fd);
        fd = -1;

        char prev[384];
        int pn = snprintf(prev, sizeof(prev), "%s.prev", path);
        if (pn <= 0 || (size_t)pn >= sizeof(prev)) {
            return;
        }
        pthread_mutex_lock(&g_fp_diag_rot_mu);
        struct stat lst;
        int lrc = lstat(path, &lst);
        if (lrc == 0 && !S_ISREG(lst.st_mode)) {
            pthread_mutex_unlock(&g_fp_diag_rot_mu);
            return;
        }
        if (lrc == 0 && S_ISREG(lst.st_mode)) {
            if (lst.st_dev == orig_dev && lst.st_ino == orig_ino && lst.st_size >= kMaxBytes - (off_t)len) {
                struct stat pst;
                if (lstat(prev, &pst) == 0 && !S_ISREG(pst.st_mode)) {
                    pthread_mutex_unlock(&g_fp_diag_rot_mu);
                    return;
                }
                if (rename(path, prev) != 0) {
                    pthread_mutex_unlock(&g_fp_diag_rot_mu);
                    return;
                }
            }
        }
        fd = diag_open_with_umask(path, file_mode, temp_umask);
        pthread_mutex_unlock(&g_fp_diag_rot_mu);
        if (fd < 0) {
            return;
        }
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size >= kMaxBytes) {
            close(fd);
            return;
        }
    }
    size_t off = 0u;
    while (off < len) {
        ssize_t wr = write(fd, line + off, len - off);
        if (wr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        off += (size_t)wr;
    }
    close(fd);
}

static void bridge_diag_log(const struct dijun_fp_bridge *b, const char *fmt, ...)
{
    if (!b || !fmt) {
        return;
    }
    char primary[320];
    primary[0] = '\0';
    if (b->state_dir[0]) {
        int pn = snprintf(primary, sizeof(primary), "%s/fp_sidecar_diag.log", b->state_dir);
        if (pn <= 0 || (size_t)pn >= sizeof(primary)) {
            primary[0] = '\0';
        }
    }
    const char *mirror = b->diag_mirror_path[0] ? b->diag_mirror_path : NULL;
    if (!primary[0] && !mirror) {
        return;
    }

    char line[448];
    int n = snprintf(line, sizeof(line), "[%llu] %s: ",
                     (unsigned long long)mono_ms_now(), DIJUN_FP_BRIDGE_BUILD_TAG);
    size_t pos = (n > 0) ? (size_t)n : 0u;
    if (pos >= sizeof(line) - 1u) {
        pos = sizeof(line) - 2u;
    } else if (pos < sizeof(line) - 2u) {
        va_list ap;
        va_start(ap, fmt);
        int m = vsnprintf(line + pos, sizeof(line) - pos - 1u, fmt, ap);
        va_end(ap);
        if (m > 0) {
            size_t add = (size_t)m;
            if (add >= sizeof(line) - pos - 1u) {
                pos = sizeof(line) - 2u;
            } else {
                pos += add;
            }
        }
    }
    line[pos++] = '\n';

    if (primary[0]) {
        diag_append_safe(primary, 0640, 0027, line, pos);
    }
    if (mirror && (!primary[0] || strcmp(mirror, primary) != 0)) {
        diag_append_safe(mirror, 0644, 0022, line, pos);
    }
}

static uint32_t g_enroll_state_tmp_seq = 0u;

static bool sync_enroll_active_locked(struct dijun_fp_bridge *b, bool active, bool refresh_timer)
{
    if (!b) return false;
    int want = active ? 1 : 0;
    if (b->enroll_active_written == want) {
        if (active && refresh_timer) {
            b->enroll_active_since_ms = mono_ms_now();
            b->enroll_active_timed_out = false;
        } else if (!active) {
            b->enroll_active_since_ms = 0ULL;
            b->enroll_active_timed_out = false;
        }
        return true;
    }
    if (!b->state_dir[0]) {
        b->enroll_active_written = want;
        b->enroll_active_since_ms = active ? mono_ms_now() : 0ULL;
        b->enroll_active_timed_out = false;
        return true;
    }
    char path[320], tmp[360];
    int pn = snprintf(path, sizeof(path), "%s/%s", b->state_dir, DIJUN_FP_ENROLL_ACTIVE_FILE_NAME);
    if (pn <= 0 || (size_t)pn >= sizeof(path)) {
        return false;
    }
    struct stat lst;
    if (lstat(path, &lst) == 0 && !S_ISREG(lst.st_mode)) {
        return false;
    }
    uint32_t seq = __atomic_add_fetch(&g_enroll_state_tmp_seq, 1u, __ATOMIC_RELAXED);
    int tn = snprintf(tmp, sizeof(tmp), "%s/.%s.tmp.%ld.%u",
                      b->state_dir, DIJUN_FP_ENROLL_ACTIVE_FILE_NAME, (long)getpid(), seq);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp)) {
        return false;
    }
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0640);
    if (fd < 0) {
        return false;
    }
    const char *txt = active ? "1\n" : "0\n";
    size_t woff = 0u;
    while (woff < 2u) {
        ssize_t w = write(fd, txt + woff, 2u - woff);
        if (w < 0) {
            if (errno == EINTR) continue;
            break;
        }
        woff += (size_t)w;
    }
    close(fd);
    if (woff == 2u) {
        if (lstat(path, &lst) == 0 && !S_ISREG(lst.st_mode)) {
            (void)unlink(tmp);
            return false;
        }
        if (rename(tmp, path) == 0) {
            b->enroll_active_written = want;
            b->enroll_active_since_ms = active ? mono_ms_now() : 0ULL;
            b->enroll_active_timed_out = false;
            return true;
        }
    }
    (void)unlink(tmp);
    return false;
}

#ifdef DIJUN_HOST_TEST_BUILD
void dijun_fp_bridge_test_set_enroll_timeout_ms(struct dijun_fp_bridge *b, uint64_t timeout_ms)
{
    if (!b) return;
    pthread_mutex_lock(&b->mu);
    b->enroll_active_timeout_ms = (timeout_ms > 0ULL) ? timeout_ms : DIJUN_FP_ENROLL_ACTIVE_TIMEOUT_MS;
    pthread_mutex_unlock(&b->mu);
}
#endif

static uint64_t mpay_boottime_ms_now(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_BOOTTIME, &ts) != 0) {
        if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
            return 0ULL;
        }
    }
    uint64_t now = (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
#ifdef DIJUN_HOST_TEST_BUILD
    now += __atomic_load_n(&g_fp_test_clock_offset_ms, __ATOMIC_ACQUIRE);
#endif
    return now;
}

bool dijun_fp_is_container_payment_session(bool host_unlocked,
                                           int32_t screen_state,
                                           bool anco_fg_active,
                                           bool lease_active)
{
    return (host_unlocked && screen_state == 1 && anco_fg_active && lease_active);
}

static bool mpay_read_kernel_boot_id(const char *src_path, char out[40])
{
    out[0] = '\0';
    const char *path = (src_path && src_path[0]) ? src_path : DIJUN_MPAY_PROC_BOOT_ID_PATH;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    char raw[48];
    ssize_t n = read(fd, raw, sizeof(raw) - 1u);
    close(fd);
    if (n < 36) {
        return false;
    }
    raw[n] = '\0';
    for (size_t i = 0u; i < 36u; ++i) {
        char c = raw[i];
        bool okc = ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                    (c >= 'A' && c <= 'F') || c == '-');
        if (!okc) {
            out[0] = '\0';
            return false;
        }
        out[i] = c;
    }
    out[36] = '\0';
    return true;
}

static bool mpay_write_state_text_dir(const char *dir, uint32_t *tmp_seq,
                                      const char *name, const char *text)
{
    if (!dir || !dir[0] || !tmp_seq || !name || !name[0] || !text) {
        return false;
    }
    int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (dfd < 0) {
        return false;
    }
    char tmp_name[96];
    uint32_t seq = __atomic_add_fetch(tmp_seq, 1u, __ATOMIC_RELAXED);
    int tn = snprintf(tmp_name, sizeof(tmp_name), ".%s.%ld.%u.tmp",
                      name, (long)getpid(), seq);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp_name)) {
        close(dfd);
        return false;
    }
    pthread_mutex_lock(&g_fp_sock_umask_mu);
    mode_t old_um = umask(0007);
    int fd = openat(dfd, tmp_name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0660);
    (void)umask(old_um);
    pthread_mutex_unlock(&g_fp_sock_umask_mu);
    if (fd < 0) {
        close(dfd);
        return false;
    }
    size_t len = strlen(text);
    size_t off = 0u;
    bool ok = true;
    while (off < len) {
        ssize_t w;
        do {
            w = write(fd, text + off, len - off);
        } while (w < 0 && errno == EINTR);
        if (w <= 0) {
            ok = false;
            break;
        }
        off += (size_t)w;
    }
    close(fd);
    if (ok) {
        if (renameat(dfd, tmp_name, dfd, name) != 0) {
            (void)unlinkat(dfd, tmp_name, 0);
            ok = false;
        }
    } else {
        (void)unlinkat(dfd, tmp_name, 0);
    }
    close(dfd);
    return ok;
}

static bool mpay_write_state_text(struct dijun_fp_bridge *b, const char *name, const char *text)
{
    if (!b) {
        return false;
    }
    return mpay_write_state_text_dir(b->mpay_state_dir, &b->mpay_tmp_seq, name, text);
}

static bool mpay_write_host_unlocked_sync_locked(struct dijun_fp_bridge *b)
{
    if (!b) {
        return false;
    }
    uint64_t gen = __atomic_load_n(&b->mpay_unlocked_published_gen, __ATOMIC_RELAXED) + 1ULL;
    __atomic_store_n(&b->mpay_unlocked_published_gen, gen, __ATOMIC_RELEASE);
    b->mpay_host_unlocked_dirty = false;
    const char *txt = b->mpay_host_unlocked ? "1\n" : "0\n";
    pthread_mutex_lock(&b->mpay_io_mu);
    bool ok = mpay_write_state_text_dir(b->mpay_state_dir, &b->mpay_tmp_seq, "host_unlocked", txt);
    pthread_mutex_unlock(&b->mpay_io_mu);
    if (ok) {
        b->mpay_unlocked_persisted_gen = gen;
    }
    return ok;
}

static void mpay_write_flag(struct dijun_fp_bridge *b, const char *name, bool val)
{
    (void)mpay_write_state_text(b, name, val ? "1\n" : "0\n");
}

static void mpay_write_boot_ts(struct dijun_fp_bridge *b, const char *name, uint64_t val)
{
    char buf[96];
    int n;
    if (b && b->mpay_boot_id[0]) {
        n = snprintf(buf, sizeof(buf), "%s %llu\n", b->mpay_boot_id, (unsigned long long)val);
    } else {
        n = snprintf(buf, sizeof(buf), "%llu\n", (unsigned long long)val);
    }
    if (n > 0 && (size_t)n < sizeof(buf)) {
        (void)mpay_write_state_text(b, name, buf);
    }
}

static int mpay_read_small_reg(const char *dir, const char *name, char *out, size_t cap)
{
    if (!dir || !dir[0] || !name || !name[0] || !out || cap < 2u) {
        return -EINVAL;
    }
    char path[320];
    int pn = snprintf(path, sizeof(path), "%s/%s", dir, name);
    if (pn <= 0 || (size_t)pn >= sizeof(path)) {
        return -ENAMETOOLONG;
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        return -errno;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -EPERM;
    }
    ssize_t n;
    do {
        n = read(fd, out, cap - 1u);
    } while (n < 0 && errno == EINTR);
    close(fd);
    if (n <= 0) {
        return -EIO;
    }
    out[n] = '\0';
    while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r' || out[n - 1] == ' ')) {
        out[--n] = '\0';
    }
    return 0;
}

static int mpay_read_flag(const char *dir, const char *name)
{
    char buf[16];
    if (mpay_read_small_reg(dir, name, buf, sizeof(buf)) != 0) {
        return -1;
    }
    if (strcmp(buf, "1") == 0) return 1;
    if (strcmp(buf, "0") == 0) return 0;
    return -1;
}

static bool mpay_read_u64(const char *dir, const char *name, uint64_t *out)
{
    char buf[40];
    if (mpay_read_small_reg(dir, name, buf, sizeof(buf)) != 0 || buf[0] == '-' || buf[0] == '\0') {
        return false;
    }
    errno = 0;
    char *endp = NULL;
    unsigned long long v = strtoull(buf, &endp, 10);
    if (errno != 0 || endp == buf || *endp != '\0') {
        return false;
    }
    *out = (uint64_t)v;
    return true;
}

/* Parse "<boot_id> <boottime_ms>" strictly validating boot generation and bounded clock. */
static bool mpay_read_boot_ts(const char *dir, const char *name, const char *expected_boot_id, uint64_t *out)
{
    char buf[96];
    if (mpay_read_small_reg(dir, name, buf, sizeof(buf)) != 0 || buf[0] == '\0') {
        return false;
    }
    const char *num_s = buf;
    if (expected_boot_id && expected_boot_id[0]) {
        const char *sp = strchr(buf, ' ');
        if (!sp || (size_t)(sp - buf) != 36u || memcmp(buf, expected_boot_id, 36u) != 0) {
            return false; /* Stale cross-reboot or missing boot_id -> Fail-Closed reject */
        }
        num_s = sp + 1;
    }
    if (num_s[0] == '-' || num_s[0] == '\0') {
        return false;
    }
    errno = 0;
    char *endp = NULL;
    unsigned long long v = strtoull(num_s, &endp, 10);
    if (errno != 0 || endp == num_s || *endp != '\0') {
        return false;
    }
    uint64_t now_b = mpay_boottime_ms_now();
    if (now_b > 0ULL && (uint64_t)v > now_b + 1000ULL) {
        return false; /* Reject impossible future timestamp */
    }
    *out = (uint64_t)v;
    return true;
}

/* Parse "<lease_id> <caller_uid> <session_id>" written by Sidecar adapter */
static bool mpay_read_soter_session(const char *dir, uint64_t *out_lease_id,
                                    uint32_t *out_uid, int64_t *out_session)
{
    char buf[96];
    if (mpay_read_small_reg(dir, "active_soter_session", buf, sizeof(buf)) != 0 || buf[0] == '\0') {
        return false;
    }
    char *p1 = NULL;
    errno = 0;
    unsigned long long lid = strtoull(buf, &p1, 10);
    if (errno != 0 || !p1 || p1 == buf || *p1 != ' ') {
        return false;
    }
    char *p2 = NULL;
    unsigned long uid = strtoul(p1 + 1, &p2, 10);
    if (errno != 0 || !p2 || p2 == p1 + 1 || *p2 != ' ') {
        return false;
    }
    char *p3 = NULL;
    long long sess = strtoll(p2 + 1, &p3, 10);
    if (errno != 0 || !p3 || p3 == p2 + 1 || *p3 != '\0') {
        return false;
    }
    *out_lease_id = (uint64_t)lid;
    *out_uid = (uint32_t)uid;
    *out_session = (int64_t)sess;
    return true;
}

static void mpay_refresh_pin_unlock_locked(struct dijun_fp_bridge *b)
{
    if (!b || b->mpay_host_unlocked || !b->mpay_pin_state_dir[0]) {
        return;
    }
    uint64_t pin_ts = 0ULL;
    if (mpay_read_boot_ts(b->mpay_pin_state_dir, "last_unlock_ms", b->mpay_boot_id, &pin_ts) &&
        pin_ts > 0ULL && pin_ts > b->mpay_last_screen_off_boot_ms) {
        b->mpay_host_unlocked = true;
        (void)mpay_write_host_unlocked_sync_locked(b);
    }
}

static void mpay_unlink_if_type(int dirfd, const char *name, bool expect_sock)
{
    struct stat st;
    if (fstatat(dirfd, name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        return;
    }
    if (expect_sock ? S_ISSOCK(st.st_mode) : S_ISREG(st.st_mode)) {
        (void)unlinkat(dirfd, name, 0);
    }
}

static void mpay_cleanup_stale_state_dfd(int state_dfd)
{
    static const char *const k_stale_state_files[] = {
        "host_unlocked",
        "host_fp_busy",
        "enroll_active",
        "anco_fg_active",
        "lease_active",
        "active_soter_session",
        "last_screen_off_ms",
        "pay_auth_active",
        "s4_enabled",
        "authwidget_fg",
    };
    for (size_t i = 0u; i < sizeof(k_stale_state_files) / sizeof(k_stale_state_files[0]); ++i) {
        mpay_unlink_if_type(state_dfd, k_stale_state_files[i], false);
    }
}

/* [XVER-P0-1] Defense-in-depth twin to dijun_sidecar_init: if dijun_fp_sidecar_bridge ever wins
 * the cold-boot race before dijun_sidecar_init publishes the new boot_id, it atomically sweeps
 * cross-reboot stale state/pin_state/sockets (u:r:dijun_sidecar_fp:s0 ALLOW on data_vendor
 * dir/file/sock_file + dac_override, O_DIRECTORY|O_NOFOLLOW symlink-safe) BEFORE renaming boot_id,
 * so dijun_sidecar_init never sees a prematurely-updated boot_id with uncleared stale files. */
static void mpay_cleanup_stale_cross_reboot(int base_dfd, const char *state_dir, const char *pin_state_dir)
{
    struct stat st_base_state;
    bool has_base_state = false;
    int state_dfd = openat(base_dfd, "state", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (state_dfd >= 0) {
        if (fstat(state_dfd, &st_base_state) == 0) {
            has_base_state = true;
        }
        mpay_cleanup_stale_state_dfd(state_dfd);
        close(state_dfd);
    }
    if (state_dir && state_dir[0]) {
        int alt_sfd = open(state_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (alt_sfd >= 0) {
            struct stat st_alt;
            if (!has_base_state || fstat(alt_sfd, &st_alt) != 0 ||
                st_alt.st_dev != st_base_state.st_dev || st_alt.st_ino != st_base_state.st_ino) {
                mpay_cleanup_stale_state_dfd(alt_sfd);
            }
            close(alt_sfd);
        }
    }

    struct stat st_base_pin;
    bool has_base_pin = false;
    int pin_dfd = openat(base_dfd, "pin_state", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (pin_dfd >= 0) {
        if (fstat(pin_dfd, &st_base_pin) == 0) {
            has_base_pin = true;
        }
        mpay_unlink_if_type(pin_dfd, "last_unlock_ms", false);
        close(pin_dfd);
    }
    if (pin_state_dir && pin_state_dir[0]) {
        int alt_pfd = open(pin_state_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (alt_pfd >= 0) {
            struct stat st_alt;
            if (!has_base_pin || fstat(alt_pfd, &st_alt) != 0 ||
                st_alt.st_dev != st_base_pin.st_dev || st_alt.st_ino != st_base_pin.st_ino) {
                mpay_unlink_if_type(alt_pfd, "last_unlock_ms", false);
            }
            close(alt_pfd);
        }
    }

    mpay_unlink_if_type(base_dfd, "host_ctl.sock", true);
    mpay_unlink_if_type(base_dfd, "upstream.sock", true);
}

/* Publish 0644 <base_dir>/boot_id from DIJUN_MPAY_PROC_BOOT_ID_PATH (zero fchmod,
 * O_DIRECTORY|O_NOFOLLOW base_dfd anchored, mutex-serialized umask(0022)). Defense-in-depth twin
 * to dijun_sidecar_init so useriam never needs proc_boot_id and post-fs-data never needs an extra
 * boot process. Sweeps cross-reboot stale state/pin_state/sockets ONLY when boot_id changes or
 * is missing (never on same-boot verification or 0600->0644 mode repair). */
static void mpay_ensure_boot_id_published_locked(struct dijun_fp_bridge *b)
{
    if (!b || !b->mpay_boot_id[0]) {
        return;
    }
    const char *ref_dir = b->mpay_pin_state_dir[0] ? b->mpay_pin_state_dir : b->mpay_state_dir;
    if (!ref_dir || !ref_dir[0]) {
        return;
    }
    size_t dlen = strlen(ref_dir);
    while (dlen > 1u && ref_dir[dlen - 1u] == '/') {
        dlen--;
    }
    const char *slash = NULL;
    for (size_t i = dlen; i > 0u; --i) {
        if (ref_dir[i - 1u] == '/') {
            slash = &ref_dir[i - 1u];
            break;
        }
    }
    if (!slash || slash <= ref_dir) {
        return;
    }
    size_t plen = (size_t)(slash - ref_dir);
    char base_dir[224];
    if (plen == 0u || plen >= sizeof(base_dir)) {
        return;
    }
    memcpy(base_dir, ref_dir, plen);
    base_dir[plen] = '\0';

    int base_dfd = open(base_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (base_dfd < 0) {
        return;
    }

    bool boot_id_matches = false;
    struct stat est;
    if (fstatat(base_dfd, "boot_id", &est, AT_SYMLINK_NOFOLLOW) == 0) {
        if (!S_ISREG(est.st_mode)) {
            close(base_dfd);
            return;
        }
        int efd = openat(base_dfd, "boot_id", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (efd >= 0) {
            char cur[48];
            ssize_t cn = read(efd, cur, sizeof(cur) - 1u);
            close(efd);
            if (cn > 0) {
                while (cn > 0 && (cur[cn - 1] == '\n' || cur[cn - 1] == '\r')) {
                    cn--;
                }
                if (cn == 36 && memcmp(cur, b->mpay_boot_id, 36u) == 0) {
                    boot_id_matches = true;
                    if ((est.st_mode & 0444) == 0444) {
                        b->mpay_boot_id_published = true;
                        close(base_dfd);
                        return;
                    }
                }
            }
        }
    } else if (errno != ENOENT) {
        close(base_dfd);
        return;
    }

    if (!boot_id_matches) {
        mpay_cleanup_stale_cross_reboot(base_dfd, b->mpay_state_dir, b->mpay_pin_state_dir);
    }

    char tmp_name[64];
    uint32_t seq = __atomic_add_fetch(&b->mpay_tmp_seq, 1u, __ATOMIC_RELAXED);
    int tn = snprintf(tmp_name, sizeof(tmp_name), ".boot_id.%ld.%u.tmp",
                      (long)getpid(), seq);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp_name)) {
        close(base_dfd);
        return;
    }
    pthread_mutex_lock(&g_fp_sock_umask_mu);
    mode_t old_um = umask(0022);
    int fd = openat(base_dfd, tmp_name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, (mode_t)0644);
    (void)umask(old_um);
    pthread_mutex_unlock(&g_fp_sock_umask_mu);
    if (fd < 0) {
        close(base_dfd);
        return;
    }
    char line[40];
    memcpy(line, b->mpay_boot_id, 36u);
    line[36] = '\n';
    size_t off = 0u;
    bool ok = true;
    while (off < 37u) {
        ssize_t w;
        do {
            w = write(fd, line + off, 37u - off);
        } while (w < 0 && errno == EINTR);
        if (w <= 0) {
            ok = false;
            break;
        }
        off += (size_t)w;
    }
    close(fd);
    if (ok && renameat(base_dfd, tmp_name, base_dfd, "boot_id") == 0) {
        b->mpay_boot_id_published = true;
    } else {
        (void)unlinkat(base_dfd, tmp_name, 0);
    }
    close(base_dfd);
}

/* Stage S4-W1: Detect first-time creation or recreation of /data/vendor/dijun_mitee_pay/state
 * (e.g. when user enables payment AFTER boot + unlock) and immediately republish all state files. */
static void mpay_ensure_state_synced_locked(struct dijun_fp_bridge *b)
{
    if (!b || !b->mpay_state_dir[0]) {
        return;
    }
    if (!b->mpay_boot_id_published) {
        mpay_ensure_boot_id_published_locked(b);
    }
    struct stat st;
    if (lstat(b->mpay_state_dir, &st) != 0 || !S_ISDIR(st.st_mode)) {
        b->mpay_state_synced = false;
        return;
    }
    bool need_sync = !b->mpay_state_synced ||
                     st.st_dev != b->mpay_state_dir_dev ||
                     st.st_ino != b->mpay_state_dir_ino;
    if (!need_sync) {
        char busy_p[256];
        int n = snprintf(busy_p, sizeof(busy_p), "%s/host_fp_busy", b->mpay_state_dir);
        if (n > 0 && (size_t)n < sizeof(busy_p) && access(busy_p, F_OK) != 0) {
            need_sync = true;
        }
    }
    if (!need_sync) {
        return;
    }
    mpay_ensure_boot_id_published_locked(b);
    /* Load persisted screen-off timestamp from this boot BEFORE evaluating PIN unlock */
    uint64_t disk_off_ms = 0ULL;
    if (mpay_read_boot_ts(b->mpay_state_dir, "last_screen_off_ms", b->mpay_boot_id, &disk_off_ms) &&
        disk_off_ms > b->mpay_last_screen_off_boot_ms) {
        b->mpay_last_screen_off_boot_ms = disk_off_ms;
    }
    if (!b->mpay_host_unlocked && b->screen_state == 1) {
        mpay_refresh_pin_unlock_locked(b);
    }
    bool enroll_now = (b->enroll_active_written == 1);
    bool ok1 = mpay_write_state_text(b, "enroll_active", enroll_now ? "1\n" : "0\n");
    bool ok2 = mpay_write_state_text(b, "host_fp_busy", b->mpay_host_fp_busy ? "1\n" : "0\n");
    bool ok3 = mpay_write_host_unlocked_sync_locked(b);
    if (b->mpay_last_screen_off_boot_ms > 0ULL) {
        mpay_write_boot_ts(b, "last_screen_off_ms", b->mpay_last_screen_off_boot_ms);
    }
    if (ok1 && ok2 && ok3) {
        b->mpay_state_dir_dev = st.st_dev;
        b->mpay_state_dir_ino = st.st_ino;
        b->mpay_state_synced = true;
    }
}

static uint64_t mpay_mono_ms_now(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

/* Fast single-deadline (< 20 ms total) HOST_PREEMPT_NOTIFY to broker host_ctl.sock (outside b->mu).
 * Returns:
 *   0  = broker returned verified 32-byte ACK with status == 0 and matching req_id
 *   1  = broker socket absent or ECONNREFUSED (broker not running; no active lease)
 *  <0  = timeout / short IO / malformed ACK (caller logs barrier diagnostic; on-disk state
 *        flags host_fp_busy/host_unlocked/enroll_active are already published Fail-Closed). */
static int mpay_send_host_preempt_notify(struct dijun_fp_bridge *b, const char *ctl_sock, uint32_t reason)
{
    if (!ctl_sock || !ctl_sock[0] || reason == 0u ||
        strlen(ctl_sock) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        return -EINVAL;
    }
    uint64_t deadline_ms = mpay_mono_ms_now() + 20ULL;
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -errno;
    }
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", ctl_sock);

    int rc = connect(fd, (struct sockaddr *)&sun, (socklen_t)sizeof(sun));
    if (rc != 0) {
        if (errno == ENOENT || errno == ECONNREFUSED) {
            close(fd);
            return 1;
        }
        if (errno != EINPROGRESS) {
            int e = -errno;
            close(fd);
            return e;
        }
        uint64_t now = mpay_mono_ms_now();
        int rem = (now < deadline_ms) ? (int)(deadline_ms - now) : 0;
        struct pollfd pfd = { fd, POLLOUT, 0 };
        if (rem <= 0 || poll(&pfd, 1, rem) <= 0 || (pfd.revents & POLLOUT) == 0) {
            close(fd);
            return -ETIMEDOUT;
        }
        int so_err = 0;
        socklen_t elen = sizeof(so_err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &elen) != 0 || so_err != 0) {
            close(fd);
            return (so_err == ECONNREFUSED || so_err == ENOENT) ? 1 : -(so_err ? so_err : EIO);
        }
    }

    uint32_t req_id = b ? __atomic_add_fetch(&b->mpay_preempt_req_seq, 1u, __ATOMIC_RELAXED) : 1u;
    if (req_id == 0u) req_id = 1u;

    struct {
        uint32_t magic;
        uint16_t version;
        uint16_t opcode;
        uint32_t flags;
        uint32_t req_id;
        uint64_t lease_id;
        uint32_t payload_len;
        int32_t  status;
        uint32_t reason;
        uint32_t reserved;
    } __attribute__((packed)) frame;
    memset(&frame, 0, sizeof(frame));
    frame.magic       = DIJUN_MPAY_WIRE_MAGIC;
    frame.version     = DIJUN_MPAY_WIRE_VERSION;
    frame.opcode      = DIJUN_MPAY_OP_HOST_PREEMPT;
    frame.flags       = DIJUN_MPAY_FLAG_REQ_HOST_ONLY;
    frame.req_id      = req_id;
    frame.lease_id    = 0ULL;
    frame.payload_len = 8u;
    frame.status      = 0;
    frame.reason      = reason;
    frame.reserved    = 0u;

    const uint8_t *p = (const uint8_t *)&frame;
    size_t off = 0u;
    while (off < sizeof(frame)) {
        ssize_t w = send(fd, p + off, sizeof(frame) - off, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (w > 0) {
            off += (size_t)w;
            continue;
        }
        if (w < 0 && errno == EINTR) continue;
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            uint64_t now = mpay_mono_ms_now();
            if (now >= deadline_ms) {
                close(fd);
                return -ETIMEDOUT;
            }
            struct pollfd pfd = { fd, POLLOUT, 0 };
            if (poll(&pfd, 1, (int)(deadline_ms - now)) <= 0) {
                close(fd);
                return -ETIMEDOUT;
            }
            continue;
        }
        int e = -(errno ? errno : EIO);
        close(fd);
        return e;
    }

    /* Await complete 32-byte broker ACK header within the same unified 20ms deadline */
    struct {
        uint32_t magic;
        uint16_t version;
        uint16_t opcode;
        uint32_t flags;
        uint32_t req_id;
        uint64_t lease_id;
        uint32_t payload_len;
        int32_t  status;
    } __attribute__((packed)) ack;
    uint8_t *ab = (uint8_t *)&ack;
    size_t aoff = 0u;
    while (aoff < sizeof(ack)) {
        ssize_t r = recv(fd, ab + aoff, sizeof(ack) - aoff, MSG_DONTWAIT);
        if (r > 0) {
            aoff += (size_t)r;
            continue;
        }
        if (r == 0) {
            close(fd);
            return -ECONNRESET;
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            uint64_t now = mpay_mono_ms_now();
            if (now >= deadline_ms) {
                close(fd);
                return -ETIMEDOUT;
            }
            struct pollfd pfd = { fd, POLLIN, 0 };
            if (poll(&pfd, 1, (int)(deadline_ms - now)) <= 0) {
                close(fd);
                return -ETIMEDOUT;
            }
            continue;
        }
        int e = -(errno ? errno : EIO);
        close(fd);
        return e;
    }
    close(fd);

    if (ack.magic != DIJUN_MPAY_WIRE_MAGIC ||
        ack.version != DIJUN_MPAY_WIRE_VERSION ||
        ack.opcode != DIJUN_MPAY_OP_HOST_PREEMPT ||
        (ack.flags & (1u << 1)) == 0u ||
        ack.req_id != req_id ||
        ack.status != 0) {
        return (ack.status < 0) ? ack.status : -EPROTO;
    }
    return 0;
}

static void wake_bridge_loop_locked(struct dijun_fp_bridge *b)
{
    if (b && b->running && b->wake_pipe[1] >= 0) {
        uint8_t wb = 1u;
        ssize_t ignored = write(b->wake_pipe[1], &wb, 1u);
        (void)ignored;
    }
}

/* b000042 P1-2: Lower replay=1 pre-auth early-1022 floor from 120ms to 0ms.
 * Live b000041 op_gen=4 proved a pre-auth (!b->op.active) LPWG 1022 arriving 89ms before
 * AUTH_START (replay=1) already finished before authenticate(), stalling unlock when gated
 * at 120ms. Live active captures remain 100% protected by:
 *   1) b->early_1022_seen is only latched when !b->op.active (normal post-AUTH 1022 never sets it),
 *   2) DEF_HAL_AUTH cancels restart if 1021/1/8 arrives during authenticate() (!b->auth_workmode_seen),
 *   3) 1023/1/1000/TOUCH_UP/non-LPWG/>1500ms all clear or bypass restart. */
#define DIJUN_FP_EARLY_1022_MIN_AGE_MS    0ULL
#define DIJUN_FP_EARLY_1022_MAX_AGE_MS 1500ULL

static bool consume_early_1022_restart_locked(struct dijun_fp_bridge *b,
                                              bool replay_ptr_down,
                                              bool from_lpwg,
                                              uint64_t now_ms)
{
    bool need_restart = false;
    if (b->early_1022_seen) {
        if (replay_ptr_down && from_lpwg && b->finger_down && now_ms >= b->early_1022_ms) {
            uint64_t age_ms = now_ms - b->early_1022_ms;
            if (age_ms >= DIJUN_FP_EARLY_1022_MIN_AGE_MS &&
                age_ms <= DIJUN_FP_EARLY_1022_MAX_AGE_MS) {
                need_restart = true;
            }
        }
        if (replay_ptr_down || now_ms < b->early_1022_ms ||
            (now_ms - b->early_1022_ms) > DIJUN_FP_EARLY_1022_MAX_AGE_MS) {
            b->early_1022_seen = false;
            b->early_1022_ms   = 0ULL;
        }
    }
    return need_restart;
}

static void fp_spec_preon_cancel_locked(struct dijun_fp_bridge *b, const char *reason)
{
    if (!b || !b->early_preon_spec_active) return;
    uint64_t sched = b->early_preon_spec_sched_id;
    b->early_preon_spec_active = false;
    b->early_preon_spec_op_gen = 0ULL;
    b->early_preon_spec_sched_id = 0ULL;
    if (b->early_preon_page != NULL &&
        dijun_fod_early_preon_publish_ex(b->early_preon_page, sched, 0ULL,
                                         DIJUN_FOD_EARLY_PREON_FLAG_CANCEL) == 0) {
        bridge_diag_log(b, "early_preon_speculative_cancel reason=%s sched=%llu",
                        reason, (unsigned long long)sched);
    }
}

static void clear_active_op_locked(struct dijun_fp_bridge *b)
{
    if (!b) return;
    fp_spec_preon_cancel_locked(b, "op_end");
    memset(&(b->op), 0, sizeof(struct fp_active_op));
    b->wd_suppress_cancel_err = false;
    b->wd_suppress_until_ms   = 0ULL;
    b->wd_err5_suppressed     = false;
    b->auth_press_1022_active = false;
    b->auth_workmode_press_deferred = false;
    b->auth_press_1022_ms     = 0ULL;
    (void)sync_enroll_active_locked(b, false, false);
    mpay_write_flag(b, "enroll_active", false);
    if (b->mpay_host_fp_busy) {
        b->mpay_host_fp_busy = false;
        mpay_write_flag(b, "host_fp_busy", false);
    }
}

const char *dijun_fp_opcode_tier(uint16_t opcode)
{
    switch (opcode) {
    case DIJUN_FP_OP_TOUCH_EVENT:
    case DIJUN_FP_OP_GET_HW_STATUS:
        return "touch_telemetry";
    case DIJUN_FP_OP_GET_EXECUTOR_INFO:
    case DIJUN_FP_OP_GET_PROPERTY:
    case DIJUN_FP_OP_SCREEN_COMMAND:
    case DIJUN_FP_OP_SET_CACHED_TMPLS:
        return "state_query";
    case DIJUN_FP_OP_ENROLL_START:
    case DIJUN_FP_OP_AUTHENTICATE:
    case DIJUN_FP_OP_IDENTIFY:
    case DIJUN_FP_OP_CANCEL:
    case DIJUN_FP_OP_DELETE:
        return "biometric_priv";
    default:
        return "unknown";
    }
}

bool dijun_fp_uid_is_allowed(uint32_t uid, bool allow_self_uid, uint32_t self_uid)
{
    /* Strictly deny uid=1000 (system) and any non-allowlisted UID.
     * dijun_fod_touch_bridge must run as uid=1115 (fingerprint_auth_host). */
    if (uid == DIJUN_UID_ROOT ||
        uid == DIJUN_UID_USERIAM ||
        uid == DIJUN_UID_USER_AUTH_HOST ||
        uid == DIJUN_UID_PIN_AUTH_HOST ||
        uid == DIJUN_UID_FP_AUTH_HOST ||
        uid == DIJUN_UID_HUKS_SERVICE ||
        (allow_self_uid && uid == self_uid)) {
        return true;
    }
    return false;
}

struct fp_state_save_snap {
    uint64_t gen;
    char     state_dir[256];
    char     boot_id[40];
    struct fp_persist_blob_v2 blob;
    bool     locked_now;
    uint64_t until_boot;
    uint64_t set_boot;
};

#ifdef DIJUN_HOST_TEST_BUILD
static pthread_mutex_t           g_fp_test_state_io_mu  = PTHREAD_MUTEX_INITIALIZER;
static dijun_fp_state_io_hook_fn g_fp_test_state_io_fn  = NULL;
static void                     *g_fp_test_state_io_ctx = NULL;

void dijun_fp_bridge_test_set_state_io_hook(dijun_fp_state_io_hook_fn fn, void *ctx)
{
    pthread_mutex_lock(&g_fp_test_state_io_mu);
    g_fp_test_state_io_fn  = fn;
    g_fp_test_state_io_ctx = ctx;
    pthread_mutex_unlock(&g_fp_test_state_io_mu);
}

static void fp_test_invoke_state_io_hook(const char *phase, uint64_t gen, bool is_async)
{
    pthread_mutex_lock(&g_fp_test_state_io_mu);
    dijun_fp_state_io_hook_fn fn = g_fp_test_state_io_fn;
    void *ctx = g_fp_test_state_io_ctx;
    pthread_mutex_unlock(&g_fp_test_state_io_mu);
    if (fn) {
        fn(phase, gen, is_async, ctx);
    }
}

void dijun_fp_bridge_test_get_state_save_stats(struct dijun_fp_bridge *b,
                                               uint64_t *out_writes,
                                               uint64_t *out_skips_clean,
                                               uint64_t *out_async_writes)
{
    if (!b) return;
    pthread_mutex_lock(&b->mu);
    if (out_writes)       *out_writes       = b->state_save_writes;
    if (out_skips_clean)  *out_skips_clean  = b->state_save_skips_clean;
    if (out_async_writes) *out_async_writes = b->state_save_async_writes;
    pthread_mutex_unlock(&b->mu);
}

bool dijun_fp_bridge_test_get_hal_ptr_down_sent(struct dijun_fp_bridge *b)
{
    if (!b) return false;
    pthread_mutex_lock(&b->mu);
    bool v = b->hal_ptr_down_sent;
    pthread_mutex_unlock(&b->mu);
    return v;
}

uint64_t dijun_fp_bridge_test_get_op_gen(struct dijun_fp_bridge *b)
{
    if (!b) return 0ULL;
    pthread_mutex_lock(&b->mu);
    uint64_t g = b->op_gen;
    pthread_mutex_unlock(&b->mu);
    return g;
}

void dijun_fp_bridge_test_inject_pending_q_cancel(struct dijun_fp_bridge *b,
                                                  uint64_t op_gen,
                                                  bool ptr_up,
                                                  bool trigger_cleanup)
{
    if (!b) return;
    pthread_mutex_lock(&b->mu);
    b->pending_q_cancel_hal     = true;
    b->pending_q_cancel_hal_gen = b->hal_gen;
    b->pending_q_cancel_op_gen  = op_gen;
    b->pending_q_cancel_ptr_up  = ptr_up;
    b->pending_q_cancel_revoke  = false;
    if (trigger_cleanup) {
        b->hal_cleanup_queued = true;
        pthread_cond_signal(&b->hal_work_cv);
    }
    pthread_mutex_unlock(&b->mu);
}
#endif

static void save_state_locked(struct dijun_fp_bridge *b);

static bool fp_state_is_locked_now_locked(const struct dijun_fp_bridge *b)
{
    return (b != NULL) && (b->templates_locked != 0u || b->lockout_ms > 0 || b->remain_attempts <= 0);
}

static bool lockout_boot_marker_exists_locked(const struct dijun_fp_bridge *b)
{
    if (!b || !b->state_dir[0]) {
        return false;
    }
    char path[320];
    int pn = snprintf(path, sizeof(path), "%s/fp_lockout_until.boot", b->state_dir);
    if (pn <= 0 || (size_t)pn >= sizeof(path)) {
        return false;
    }
    struct stat st;
    return (lstat(path, &st) == 0 && S_ISREG(st.st_mode));
}

static bool write_lockout_boot_marker_io(uint32_t *tmp_seq, const struct fp_state_save_snap *snap)
{
    if (!tmp_seq || !snap || !snap->state_dir[0]) {
        return false;
    }
    char path[320];
    int pn = snprintf(path, sizeof(path), "%s/fp_lockout_until.boot", snap->state_dir);
    if (pn <= 0 || (size_t)pn >= sizeof(path)) {
        return false;
    }
    if (!snap->locked_now || !snap->boot_id[0]) {
        struct stat st;
        if (lstat(path, &st) == 0 && S_ISREG(st.st_mode)) {
            if (unlink(path) != 0 && errno != ENOENT) {
                return true;
            }
        }
        return false;
    }

    struct stat existing;
    bool has_existing_reg = false;
    if (lstat(path, &existing) == 0) {
        if (!S_ISREG(existing.st_mode)) {
            return false;
        }
        has_existing_reg = true;
    } else if (errno != ENOENT) {
        has_existing_reg = true;
    }
    char tmp[360];
    uint32_t seq = __atomic_add_fetch(tmp_seq, 1u, __ATOMIC_RELAXED);
    int tn = snprintf(tmp, sizeof(tmp), "%s/.fp_lockout_until.boot.%ld.%u.tmp",
                      snap->state_dir, (long)getpid(), seq);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp)) {
        return has_existing_reg;
    }
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, (mode_t)0600);
    if (fd < 0) {
        return has_existing_reg;
    }
    char line[128];
    int n = snprintf(line, sizeof(line), "%s %llu %llu\n",
                     snap->boot_id, (unsigned long long)snap->until_boot,
                     (unsigned long long)snap->set_boot);
    bool ok = false;
    if (n > 0 && (size_t)n < sizeof(line)) {
        size_t off = 0u;
        ok = true;
        while (off < (size_t)n) {
            ssize_t w;
            do {
                w = write(fd, line + off, (size_t)n - off);
            } while (w < 0 && errno == EINTR);
            if (w <= 0) {
                ok = false;
                break;
            }
            off += (size_t)w;
        }
    }
    if (ok && (fsync(fd) == 0 || errno == EINVAL)) {
        close(fd);
        if (lstat(path, &existing) == 0 && !S_ISREG(existing.st_mode)) {
            (void)unlink(tmp);
            return false;
        }
        if (rename(tmp, path) != 0) {
            (void)unlink(tmp);
            return has_existing_reg;
        }
        return true;
    }
    close(fd);
    (void)unlink(tmp);
    return has_existing_reg;
}

static bool read_lockout_boot_marker_locked(const struct dijun_fp_bridge *b,
                                            uint64_t *out_until_boot,
                                            uint64_t *out_set_boot)
{
    if (out_until_boot) *out_until_boot = 0ULL;
    if (out_set_boot)   *out_set_boot   = 0ULL;
    if (!b || !b->state_dir[0] || !b->mpay_boot_id[0]) {
        return false;
    }
    char buf[128];
    if (mpay_read_small_reg(b->state_dir, "fp_lockout_until.boot", buf, sizeof(buf)) != 0 || buf[0] == '\0') {
        return false;
    }
    const char *sp1 = strchr(buf, ' ');
    if (!sp1 || (size_t)(sp1 - buf) != 36u || memcmp(buf, b->mpay_boot_id, 36u) != 0) {
        return false;
    }
    errno = 0;
    char *p2 = NULL;
    unsigned long long until_v = strtoull(sp1 + 1, &p2, 10);
    if (errno != 0 || !p2 || p2 == sp1 + 1 || *p2 != ' ') {
        return false;
    }
    char *p3 = NULL;
    unsigned long long set_v = strtoull(p2 + 1, &p3, 10);
    if (errno != 0 || !p3 || p3 == p2 + 1 || *p3 != '\0') {
        return false;
    }
    uint64_t now_b = mpay_boottime_ms_now();
    if (now_b > 0ULL && ((uint64_t)set_v > now_b + 1000ULL ||
                         (uint64_t)until_v > now_b + (uint64_t)DIJUN_FP_LOCKOUT_MS + 1000ULL)) {
        return false;
    }
    if (out_until_boot) *out_until_boot = (uint64_t)until_v;
    if (out_set_boot)   *out_set_boot   = (uint64_t)set_v;
    return true;
}

static bool fp_poll_pin_unlock_reset_locked(struct dijun_fp_bridge *b, bool *out_need_hal_reset)
{
    if (out_need_hal_reset) {
        *out_need_hal_reset = false;
    }
    if (!b || !b->mpay_pin_state_dir[0] || !b->mpay_boot_id[0]) {
        return false;
    }
    uint64_t pin_ts = 0ULL;
    if (!mpay_read_boot_ts(b->mpay_pin_state_dir, "last_unlock_ms", b->mpay_boot_id, &pin_ts) ||
        pin_ts == 0ULL) {
        return false;
    }
    if (pin_ts <= b->last_consumed_pin_unlock_ms) {
        return false;
    }
    if (b->lockout_set_boot_ms > 0ULL && pin_ts < b->lockout_set_boot_ms) {
        b->last_consumed_pin_unlock_ms = pin_ts;
        return false;
    }
    b->last_consumed_pin_unlock_ms = pin_ts;
    bool was_locked = (b->templates_locked != 0u ||
                       b->lockout_ms > 0 ||
                       b->remain_attempts < DIJUN_FP_MAX_ATTEMPTS ||
                       b->hw_lockout_dirty);
    if (!was_locked) {
        return false;
    }
    uint32_t prev_tlock = b->templates_locked;
    int32_t  prev_rem   = b->remain_attempts;
    int32_t  prev_lms   = b->lockout_ms;
    b->templates_locked    = 0u;
    b->remain_attempts     = DIJUN_FP_MAX_ATTEMPTS;
    b->lockout_ms          = 0;
    b->lockout_until_ms    = 0ULL;
    b->lockout_set_boot_ms = 0ULL;
    b->hw_lockout_dirty    = true;
    save_state_locked(b);
    bridge_diag_log(b, "pin_unlock_reset_fp_lockout pin_ts=%llu prev_tlock=%u prev_rem=%d prev_lockMs=%d",
                    (unsigned long long)pin_ts, prev_tlock, prev_rem, prev_lms);
    if (out_need_hal_reset && b->mfp_aidl_ready != 0u) {
        *out_need_hal_reset = true;
    } else {
        b->pending_pin_reset_lockout = true;
        b->pending_pin_reset_uid     = 100u;
        if (b->running && b->wake_pipe[1] >= 0) {
            uint8_t wb = 1u;
            ssize_t ignored = write(b->wake_pipe[1], &wb, 1u);
            (void)ignored;
        }
    }
    return true;
}

static void queue_orphan_remove_fids_locked(struct dijun_fp_bridge *b,
                                            const uint32_t *fids,
                                            uint32_t cnt)
{
    if (!b || !fids || cnt == 0u) {
        return;
    }
    bool added = false;
    for (uint32_t i = 0u; i < cnt; ++i) {
        uint32_t fid = fids[i];
        if (fid == 0u) continue;
        bool dup = false;
        for (uint32_t k = 0u; k < b->pending_orphan_remove_cnt && k < 8u; ++k) {
            if (b->pending_orphan_remove_fids[k] == fid) {
                dup = true;
                break;
            }
        }
        if (!dup && b->pending_orphan_remove_cnt < 8u) {
            b->pending_orphan_remove_fids[b->pending_orphan_remove_cnt++] = fid;
            added = true;
        }
    }
    if (added && b->running && b->wake_pipe[1] >= 0) {
        uint8_t wb = 1u;
        ssize_t ignored = write(b->wake_pipe[1], &wb, 1u);
        (void)ignored;
    }
}

static void reconcile_cached_tmpls_locked(struct dijun_fp_bridge *b,
                                          uint32_t out_fids[8],
                                          uint32_t *out_fid_cnt)
{
    if (out_fid_cnt) {
        *out_fid_cnt = 0u;
    }
    if (!b || !b->auth_tmpls_valid) {
        return;
    }
    if (b->auth_tmpl_count == 0u) {
        uint32_t local_cnt = 0u;
        for (int i = 0; i < DIJUN_MAX_FP_TEMPLATES; ++i) {
            if (b->tmpls[i].valid) local_cnt++;
        }
        if (!b->state_clean_or_loaded || local_cnt > 0u) {
            return;
        }
    }
    if (b->op.active && b->op.op_kind == DIJUN_FP_OP_ENROLL_START) {
        return;
    }

    uint32_t rm_fids[8];
    uint32_t rm_cnt = 0u;
    uint32_t local_pruned = 0u;
    uint32_t ta_pruned = 0u;

    for (int i = 0; i < DIJUN_MAX_FP_TEMPLATES; ++i) {
        if (!b->tmpls[i].valid) continue;
        bool in_auth = false;
        for (uint32_t k = 0u; k < b->auth_tmpl_count && k < 8u; ++k) {
            if (b->auth_tmpl_ids[k] == b->tmpls[i].template_id) {
                in_auth = true;
                break;
            }
        }
        if (!in_auth) {
            uint32_t fid = b->tmpls[i].hw_fid;
            uint64_t tid = b->tmpls[i].template_id;
            bridge_diag_log(b, "reconcile_orphan_tmpl hw_fid=%u tid=%llu",
                            fid, (unsigned long long)tid);
            if (fid != 0u && rm_cnt < 8u) {
                bool dup = false;
                for (uint32_t r = 0u; r < rm_cnt; ++r) {
                    if (rm_fids[r] == fid) { dup = true; break; }
                }
                if (!dup) rm_fids[rm_cnt++] = fid;
            }
            wipe_bytes(&b->tmpls[i], sizeof(b->tmpls[i]));
            local_pruned++;
        }
    }
    if (local_pruned > 0u) {
        save_state_locked(b);
    }

    if (b->ta_enum_valid && b->ta_enum_count > 0u) {
        uint32_t kept_fids[16];
        uint32_t kept_cnt = 0u;
        for (uint32_t j = 0u; j < b->ta_enum_count && j < 16u; ++j) {
            uint32_t fid = b->ta_enum_fids[j];
            if (fid == 0u) continue;
            bool mapped = false;
            for (int i = 0; i < DIJUN_MAX_FP_TEMPLATES; ++i) {
                if (b->tmpls[i].valid && b->tmpls[i].hw_fid == fid) {
                    mapped = true;
                    break;
                }
            }
            if (mapped) {
                kept_fids[kept_cnt++] = fid;
            } else {
                bridge_diag_log(b, "reconcile_ta_orphan_fid hw_fid=%u", fid);
                if (rm_cnt < 8u) {
                    bool dup = false;
                    for (uint32_t r = 0u; r < rm_cnt; ++r) {
                        if (rm_fids[r] == fid) { dup = true; break; }
                    }
                    if (!dup) rm_fids[rm_cnt++] = fid;
                }
                ta_pruned++;
            }
        }
        memset(b->ta_enum_fids, 0, sizeof(b->ta_enum_fids));
        if (kept_cnt > 0u) {
            memcpy(b->ta_enum_fids, kept_fids, kept_cnt * sizeof(uint32_t));
        }
        b->ta_enum_count = kept_cnt;
    }

    if (local_pruned > 0u || ta_pruned > 0u) {
        bridge_diag_log(b, "set_cached_tmpls_reconciled auth_cnt=%u local_pruned=%u ta_pruned=%u rm_cnt=%u",
                        b->auth_tmpl_count, local_pruned, ta_pruned, rm_cnt);
    }
    if (out_fids && out_fid_cnt) {
        for (uint32_t r = 0u; r < rm_cnt; ++r) {
            out_fids[r] = rm_fids[r];
        }
        *out_fid_cnt = rm_cnt;
    } else if (rm_cnt > 0u) {
        queue_orphan_remove_fids_locked(b, rm_fids, rm_cnt);
    }
}

static void refresh_lockout_locked(struct dijun_fp_bridge *b)
{
    if (b->templates_locked != 0u) {
        /* Permanent lockout NEVER auto-expires; requires verified PIN unlock or explicit UNLOCK_TEMPLATE. */
        return;
    }
    if (b->lockout_ms > 0 && b->lockout_until_ms != 0ULL) {
        uint64_t now = mono_ms_now();
        if (now >= b->lockout_until_ms) {
            b->lockout_ms          = 0;
            b->lockout_until_ms    = 0ULL;
            b->lockout_set_boot_ms = 0ULL;
            if (b->remain_attempts <= 0) {
                b->remain_attempts = DIJUN_FP_MAX_ATTEMPTS;
            }
            save_state_locked(b);
            bridge_diag_log(b, "timed_lockout_expired_restored remain=%d", b->remain_attempts);
        } else {
            b->lockout_ms = (int32_t)(b->lockout_until_ms - now);
        }
    } else if (b->remain_attempts <= 0 && b->lockout_ms <= 0) {
        b->remain_attempts     = DIJUN_FP_MAX_ATTEMPTS;
        b->lockout_until_ms    = 0ULL;
        b->lockout_set_boot_ms = 0ULL;
        save_state_locked(b);
    }
}

static void build_state_save_snap_locked(const struct dijun_fp_bridge *b,
                                         uint64_t gen,
                                         struct fp_state_save_snap *snap)
{
    memset(snap, 0, sizeof(*snap));
    snap->gen = gen;
    snprintf(snap->state_dir, sizeof(snap->state_dir), "%s", b->state_dir);
    snprintf(snap->boot_id, sizeof(snap->boot_id), "%s", b->mpay_boot_id);
    snap->blob.magic            = DIJUN_FP_STATE_MAGIC;
    snap->blob.version          = DIJUN_FP_STATE_VERSION;
    snap->blob.next_fp_tid      = b->next_fp_tid;
    memcpy(snap->blob.hmac_key, b->hmac_key, 32u);
    memcpy(snap->blob.pub_key, b->pub_key, 32u);
    snap->blob.remain_attempts  = b->remain_attempts;
    snap->blob.lockout_ms       = b->lockout_ms;
    snap->blob.templates_locked = b->templates_locked;
    for (int i = 0; i < DIJUN_MAX_FP_TEMPLATES; ++i) {
        bool v = (b->tmpls[i].valid && b->tmpls[i].hw_fid != 0u && b->tmpls[i].template_id != 0ULL);
        snap->blob.tmpls[i].valid       = v ? 1u : 0u;
        snap->blob.tmpls[i].user_id     = v ? b->tmpls[i].user_id : 0u;
        snap->blob.tmpls[i].hw_fid      = v ? b->tmpls[i].hw_fid : 0u;
        snap->blob.tmpls[i].template_id = v ? b->tmpls[i].template_id : 0ULL;
    }
    dijun_hmac_sha256(b->hmac_key, 32u,
                      (const uint8_t *)&snap->blob, offsetof(struct fp_persist_blob_v2, mac),
                      snap->blob.mac);

    snap->locked_now = fp_state_is_locked_now_locked(b);
    if (snap->locked_now && snap->boot_id[0]) {
        uint64_t now_mono = mono_ms_now();
        uint64_t now_boot = mpay_boottime_ms_now();
        uint64_t rem_ms   = 0ULL;
        if (b->templates_locked == 0u) {
            if (b->lockout_until_ms > now_mono) {
                rem_ms = b->lockout_until_ms - now_mono;
            } else if (b->lockout_ms > 0) {
                rem_ms = (uint64_t)b->lockout_ms;
            }
            if (rem_ms > (uint64_t)DIJUN_FP_LOCKOUT_MS) {
                rem_ms = (uint64_t)DIJUN_FP_LOCKOUT_MS;
            }
        }
        snap->until_boot = (b->templates_locked == 0u && rem_ms > 0ULL) ? (now_boot + rem_ms) : 0ULL;
        snap->set_boot   = b->lockout_set_boot_ms ? b->lockout_set_boot_ms : now_boot;
    }
}

static bool write_state_save_snap_io(struct dijun_fp_bridge *b,
                                     const struct fp_state_save_snap *snap,
                                     bool is_async,
                                     bool *out_skipped_stale,
                                     bool *out_marker_active)
{
    if (out_skipped_stale) *out_skipped_stale = false;
#ifdef DIJUN_HOST_TEST_BUILD
    fp_test_invoke_state_io_hook("before_lock", snap->gen, is_async);
#else
    (void)is_async;
#endif
    pthread_mutex_lock(&b->state_io_mu);
    if (__atomic_load_n(&b->state_save_published_gen, __ATOMIC_ACQUIRE) != snap->gen) {
        pthread_mutex_unlock(&b->state_io_mu);
        if (out_skipped_stale) *out_skipped_stale = true;
#ifdef DIJUN_HOST_TEST_BUILD
        fp_test_invoke_state_io_hook("skipped_stale", snap->gen, is_async);
#endif
        return false;
    }
#ifdef DIJUN_HOST_TEST_BUILD
    fp_test_invoke_state_io_hook("before_fsync", snap->gen, is_async);
#endif
    char path[320], tmp[360];
    int pn = snprintf(path, sizeof(path), "%s/fp_state.bin", snap->state_dir);
    uint32_t seq = __atomic_add_fetch(&b->mpay_tmp_seq, 1u, __ATOMIC_RELAXED);
    int tn = snprintf(tmp, sizeof(tmp), "%s/fp_state.bin.tmp.%ld.%u",
                      snap->state_dir, (long)getpid(), seq);
    bool saved_ok = false;
    if (pn > 0 && (size_t)pn < sizeof(path) && tn > 0 && (size_t)tn < sizeof(tmp)) {
        int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd >= 0) {
            const uint8_t *p = (const uint8_t *)&snap->blob;
            size_t off = 0u;
            bool ok = true;
            while (off < sizeof(snap->blob)) {
                ssize_t w = write(fd, p + off, sizeof(snap->blob) - off);
                if (w <= 0) {
                    if (w < 0 && errno == EINTR) continue;
                    ok = false;
                    break;
                }
                off += (size_t)w;
            }
            if (ok && (fsync(fd) == 0 || errno == EINVAL)) {
                close(fd);
                if (rename(tmp, path) == 0) {
                    saved_ok = true;
                } else {
                    (void)unlink(tmp);
                }
            } else {
                close(fd);
                (void)unlink(tmp);
            }
        }
    }
    bool marker_active = false;
    if (saved_ok || snap->locked_now) {
        marker_active = write_lockout_boot_marker_io(&b->mpay_tmp_seq, snap);
        if (out_marker_active) *out_marker_active = marker_active;
    }
    pthread_mutex_unlock(&b->state_io_mu);
#ifdef DIJUN_HOST_TEST_BUILD
    fp_test_invoke_state_io_hook(saved_ok ? "after_save_ok" : "after_save_err", snap->gen, is_async);
#endif
    return saved_ok;
}

static void save_state_locked(struct dijun_fp_bridge *b)
{
    if (!b || !b->state_dir[0]) {
        return;
    }
    uint64_t gen = __atomic_load_n(&b->state_save_published_gen, __ATOMIC_RELAXED) + 1ULL;
    __atomic_store_n(&b->state_save_published_gen, gen, __ATOMIC_RELEASE);
    b->state_save_dirty = false;
    struct fp_state_save_snap snap;
    build_state_save_snap_locked(b, gen, &snap);
    bool skipped = false;
    bool marker_active = b->persisted_lockout_marker_active;
    bool ok = write_state_save_snap_io(b, &snap, false, &skipped, &marker_active);
    wipe_bytes(&snap, sizeof(snap));
    if (ok) {
        b->state_persisted_gen = gen;
        b->state_persisted_valid = true;
        b->persisted_lockout_marker_active = marker_active;
        b->state_save_writes++;
    } else if (!skipped) {
        b->state_persisted_valid = false;
        if (marker_active) {
            b->persisted_lockout_marker_active = true;
        }
    }
}

static void flush_dirty_state_sync_locked(struct dijun_fp_bridge *b)
{
    if (!b) {
        return;
    }
    if (b->mpay_state_dir[0] != '\0') {
        uint64_t mpub = __atomic_load_n(&b->mpay_unlocked_published_gen, __ATOMIC_RELAXED);
        if (b->mpay_host_unlocked_dirty || b->mpay_unlocked_persisted_gen != mpub) {
            (void)mpay_write_host_unlocked_sync_locked(b);
        }
    }
    if (b->state_dir[0] != '\0' && b->state_clean_or_loaded) {
        uint64_t pub = __atomic_load_n(&b->state_save_published_gen, __ATOMIC_RELAXED);
        bool stale_marker = (b->persisted_lockout_marker_active && !fp_state_is_locked_now_locked(b));
        if (b->state_save_dirty || !b->state_persisted_valid ||
            b->state_persisted_gen != pub || stale_marker) {
            save_state_locked(b);
        }
    }
}

static bool load_state_locked(struct dijun_fp_bridge *b)
{
    b->state_clean_or_loaded = false;
    if (!b->state_dir[0]) {
        return false;
    }
    char path[320];
    snprintf(path, sizeof(path), "%s/fp_state.bin", b->state_dir);
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        int err = errno;
        if (err == ENOENT) {
            struct stat dst;
            struct stat fst;
            bool dir_ok = (stat(b->state_dir, &dst) == 0 && S_ISDIR(dst.st_mode));
            int derr = dir_ok ? 0 : errno;
            bool dir_acc = dir_ok && (access(b->state_dir, R_OK | X_OK) == 0);
            int aerr = (!dir_ok || dir_acc) ? 0 : errno;
            bool file_absent = false;
            int lerr = 0;
            bool is_link = false;
            if (dir_acc) {
                if (lstat(path, &fst) != 0) {
                    lerr = errno;
                    file_absent = (lerr == ENOENT);
                } else {
                    is_link = S_ISLNK(fst.st_mode);
                    lerr = EEXIST;
                }
            }
            if (file_absent) {
                b->state_clean_or_loaded = true;
                bridge_diag_log(b, "state_missing_clean_boot");
            } else {
                bridge_diag_log(b, "state_missing_unclean dir_ok=%d dir_errno=%d acc_errno=%d lstat_errno=%d is_link=%d",
                                dir_ok ? 1 : 0, derr, aerr, lerr, is_link ? 1 : 0);
            }
        } else {
            bridge_diag_log(b, "state_open_failed errno=%d", err);
        }
        return false;
    }
    struct fp_persist_blob_v2 blob;
    uint8_t *p = (uint8_t *)&blob;
    size_t off = 0;
    while (off < sizeof(blob)) {
        ssize_t r = read(fd, p + off, sizeof(blob) - off);
        if (r <= 0) {
            if (r < 0 && errno == EINTR) continue;
            break;
        }
        off += (size_t)r;
    }
    close(fd);

    /* Reject legacy version 1 (software fake sample_digest) or tampered state blobs! */
    if (off != sizeof(blob) || blob.magic != DIJUN_FP_STATE_MAGIC || blob.version != DIJUN_FP_STATE_VERSION) {
        uint32_t old_ver = (off >= 8u) ? blob.version : 0u;
        wipe_bytes(&blob, sizeof(blob));
        bridge_diag_log(b, "purged_legacy_or_invalid_fp_state bytes=%zu ver=%u", off, old_ver);
        return false;
    }
    uint8_t expect[32];
    dijun_hmac_sha256(blob.hmac_key, 32u,
                      (const uint8_t *)&blob, offsetof(struct fp_persist_blob_v2, mac),
                      expect);
    uint8_t diff = 0u;
    for (int i = 0; i < 32; ++i) {
        diff |= (uint8_t)(expect[i] ^ blob.mac[i]);
    }
    wipe_bytes(expect, sizeof(expect));
    if (diff != 0u) {
        wipe_bytes(&blob, sizeof(blob));
        bridge_diag_log(b, "state_hmac_invalid");
        return false;
    }

    b->next_fp_tid      = blob.next_fp_tid ? blob.next_fp_tid : 0x4758555300000001ULL;
    memcpy(b->hmac_key, blob.hmac_key, 32u);
    memcpy(b->pub_key, blob.pub_key, 32u);
    b->templates_locked    = blob.templates_locked;
    b->lockout_set_boot_ms = 0ULL;

    bool need_resave_lockout = false;
    uint64_t marker_until = 0ULL;
    uint64_t marker_set   = 0ULL;
    bool same_boot_marker = read_lockout_boot_marker_locked(b, &marker_until, &marker_set);

    if (b->templates_locked != 0u) {
        /* Permanent lockout survives reboot until verified PIN unlock or explicit UNLOCK_TEMPLATE. */
        b->remain_attempts     = 0;
        b->lockout_ms          = (blob.lockout_ms > 0) ? blob.lockout_ms : DIJUN_FP_LOCKOUT_MS;
        b->lockout_until_ms    = 0ULL;
        b->lockout_set_boot_ms = same_boot_marker ? marker_set : 0ULL;
        b->hw_lockout_dirty    = true;
    } else if (blob.lockout_ms > 0 || blob.remain_attempts <= 0) {
        uint64_t now_boot = mpay_boottime_ms_now();
        if (same_boot_marker && marker_until > now_boot &&
            (marker_until - now_boot) <= (uint64_t)DIJUN_FP_LOCKOUT_MS) {
            uint64_t rem = marker_until - now_boot;
            b->remain_attempts     = 0;
            b->lockout_ms          = (int32_t)rem;
            b->lockout_until_ms    = mono_ms_now() + rem;
            b->lockout_set_boot_ms = marker_set;
            b->hw_lockout_dirty    = true;
        } else {
            b->remain_attempts     = DIJUN_FP_MAX_ATTEMPTS;
            b->lockout_ms          = 0;
            b->lockout_until_ms    = 0ULL;
            b->lockout_set_boot_ms = 0ULL;
            b->hw_lockout_dirty    = true;
            need_resave_lockout    = true;
            bridge_diag_log(b, "coldboot_cleared_transient_lockout prev_rem=%d prev_lockMs=%d same_boot=%d",
                            blob.remain_attempts, blob.lockout_ms, same_boot_marker ? 1 : 0);
        }
    } else {
        b->remain_attempts  = (blob.remain_attempts > DIJUN_FP_MAX_ATTEMPTS)
                              ? DIJUN_FP_MAX_ATTEMPTS
                              : blob.remain_attempts;
        b->lockout_ms       = 0;
        b->lockout_until_ms = 0ULL;
    }
    uint32_t loaded_cnt = 0u;
    for (int i = 0; i < DIJUN_MAX_FP_TEMPLATES; ++i) {
        if (blob.tmpls[i].valid != 0u && blob.tmpls[i].hw_fid != 0u && blob.tmpls[i].template_id != 0ULL) {
            b->tmpls[i].valid       = true;
            b->tmpls[i].user_id     = blob.tmpls[i].user_id ? blob.tmpls[i].user_id : 100u;
            b->tmpls[i].hw_fid      = blob.tmpls[i].hw_fid;
            b->tmpls[i].template_id = blob.tmpls[i].template_id;
            loaded_cnt++;
        }
    }
    bridge_diag_log(b, "state_loaded enrolled=%u next_tid=%llu rem=%d lockMs=%d tlock=%u",
                    loaded_cnt, (unsigned long long)b->next_fp_tid,
                    b->remain_attempts, b->lockout_ms, b->templates_locked);
    int32_t  blob_remain_raw   = blob.remain_attempts;
    int32_t  blob_lock_raw     = blob.lockout_ms;
    uint64_t blob_next_tid_raw = blob.next_fp_tid;
    wipe_bytes(&blob, sizeof(blob));
    b->persisted_lockout_marker_active = same_boot_marker || lockout_boot_marker_exists_locked(b);
    if (need_resave_lockout) {
        save_state_locked(b);
    } else {
        uint64_t pub = __atomic_load_n(&b->state_save_published_gen, __ATOMIC_RELAXED);
        b->state_persisted_gen = pub;
        b->state_save_dirty = false;
        b->state_persisted_valid = (blob_next_tid_raw != 0ULL &&
                                    b->remain_attempts == blob_remain_raw &&
                                    b->lockout_ms == blob_lock_raw);
    }
    b->state_clean_or_loaded = true;
    return true;
}

static int send_frame_fd(int fd, uint8_t msg_type, uint16_t opcode,
                         uint32_t req_id, int32_t status,
                         const void *payload, uint32_t plen)
{
    if (fd < 0 || plen > DIJUN_SC_MAX_PAYLOAD) {
        return -EINVAL;
    }
    struct dijun_sc_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic       = DIJUN_SC_MAGIC;
    hdr.version     = DIJUN_SC_VERSION;
    hdr.subsys      = DIJUN_SUBSYS_FP;
    hdr.msg_type    = msg_type;
    hdr.opcode      = opcode;
    hdr.fd_count    = 0;
    hdr.req_id      = req_id;
    hdr.payload_len = plen;
    hdr.status      = status;

    struct iovec iov[2];
    iov[0].iov_base = &hdr;
    iov[0].iov_len  = sizeof(hdr);
    size_t cnt = 1;
    if (payload && plen > 0u) {
        iov[1].iov_base = (void *)(uintptr_t)payload;
        iov[1].iov_len  = plen;
        cnt = 2;
    }
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov    = iov;
    msg.msg_iovlen = cnt;

    ssize_t w;
    do {
        w = sendmsg(fd, &msg, MSG_NOSIGNAL);
    } while (w < 0 && errno == EINTR);
    return (w == (ssize_t)(sizeof(hdr) + (size_t)plen)) ? 0 : -EIO;
}

static uint32_t resolve_op_uid_locked(const struct dijun_fp_bridge *b)
{
    if (b->op.user_id != 0u) {
        return b->op.user_id;
    }
    for (int i = 0; i < DIJUN_MAX_FP_TEMPLATES; ++i) {
        if (!b->tmpls[i].valid) continue;
        if (b->op.template_count == 0u) {
            return b->tmpls[i].user_id ? b->tmpls[i].user_id : 100u;
        }
        for (uint32_t k = 0; k < b->op.template_count && k < 8u; ++k) {
            if (b->op.template_ids[k] == b->tmpls[i].template_id) {
                return b->tmpls[i].user_id ? b->tmpls[i].user_id : 100u;
            }
        }
    }
    return 100u;
}

/* Emit stock HarmonyOS 7.0 SceneBoard failure / lockout sequence:
 * OnTip(6 FINGER_DOWN) -> OnTip(10001 authResult=1|9) -> OnResult(1|3).
 * NEVER emits authResult=0 or OnResult(0)! */
static void emit_auth_reject_locked(struct dijun_fp_bridge *b,
                                    int target_fd,
                                    uint16_t opcode,
                                    uint64_t schedule_id,
                                    uint32_t user_id,
                                    bool count_attempt,
                                    const char *reason)
{
    refresh_lockout_locked(b);
    if (!b->templates_locked && b->remain_attempts > 0 && count_attempt) {
        b->remain_attempts--;
        if (b->remain_attempts <= 0) {
            b->remain_attempts     = 0;
            b->lockout_ms          = DIJUN_FP_LOCKOUT_MS;
            b->lockout_until_ms    = mono_ms_now() + (uint64_t)DIJUN_FP_LOCKOUT_MS;
            b->lockout_set_boot_ms = mpay_boottime_ms_now();
            b->hw_lockout_dirty    = true;
        }
        save_state_locked(b);
    }

    bool is_locked = (b->templates_locked != 0u || b->remain_attempts <= 0 || b->lockout_ms > 0);
    int32_t lock_ms = is_locked ? (b->lockout_ms > 0 ? b->lockout_ms : DIJUN_FP_LOCKOUT_MS) : 0;
    int32_t rem_att = is_locked ? 0 : b->remain_attempts;

    struct dijun_fp_async_evt tip_down;
    memset(&tip_down, 0, sizeof(tip_down));
    tip_down.evt_kind           = DIJUN_FP_EVT_TIP;
    tip_down.result_or_tip_code = DIJUN_FP_TIP_OHOS_FINGER_DOWN;
    tip_down.schedule_id        = schedule_id;
    tip_down.oled_hbm_spot      = 0u;
    (void)send_frame_fd(target_fd, DIJUN_MSG_ASYNC_EVT, opcode, 0u, 0, &tip_down, sizeof(tip_down));

    struct dijun_fp_async_evt tip_res;
    memset(&tip_res, 0, sizeof(tip_res));
    tip_res.evt_kind            = DIJUN_FP_EVT_TIP;
    tip_res.result_or_tip_code  = DIJUN_FP_TIP_OHOS_SINGLE_PRESS_RESULT;
    tip_res.schedule_id         = schedule_id;
    tip_res.template_id         = 0ULL;
    tip_res.remaining_pct       = is_locked ? DIJUN_FP_ACQ_RES_LOCKED : DIJUN_FP_ACQ_RES_FAIL;
    tip_res.remaining_samples   = user_id ? user_id : 100u;
    tip_res.remain_attempts     = rem_att;
    tip_res.lockout_duration_ms = lock_ms;
    tip_res.oled_hbm_spot       = 0u;
    (void)send_frame_fd(target_fd, DIJUN_MSG_ASYNC_EVT, opcode, 0u, 0, &tip_res, sizeof(tip_res));

    struct dijun_fp_async_evt res;
    memset(&res, 0, sizeof(res));
    res.evt_kind            = DIJUN_FP_EVT_RESULT;
    res.result_or_tip_code  = is_locked ? 3 : 1;
    res.schedule_id         = schedule_id;
    res.template_id         = 0ULL;
    res.remain_attempts     = rem_att;
    res.lockout_duration_ms = lock_ms;
    res.oled_hbm_spot       = 0u;
    res.auth_token.version  = 0xFEu;
    (void)send_frame_fd(target_fd, DIJUN_MSG_ASYNC_EVT, opcode, 0u, 0, &res, sizeof(res));

    bridge_diag_log(b, "auth_reject sched=%llu reason=%s rc=%d rem=%d lockMs=%d",
                    (unsigned long long)schedule_id, reason ? reason : "reject",
                    res.result_or_tip_code, rem_att, lock_ms);
}

static void emit_enroll_reject_locked(struct dijun_fp_bridge *b,
                                      int target_fd,
                                      uint64_t schedule_id,
                                      const char *reason)
{
    struct dijun_fp_async_evt fin;
    memset(&fin, 0, sizeof(fin));
    fin.evt_kind            = DIJUN_FP_EVT_RESULT;
    fin.result_or_tip_code  = 1;
    fin.schedule_id         = schedule_id;
    fin.remain_attempts     = b->remain_attempts;
    fin.oled_hbm_spot       = 0u;
    fin.auth_token.version  = 0xFEu;
    static const uint8_t kFailTag[8] = {'D', 'J', 'F', 'F', 'W', '4', '3', '!'};
    memcpy(fin.auth_token.hmac, kFailTag, sizeof(kFailTag));
    (void)send_frame_fd(target_fd, DIJUN_MSG_ASYNC_EVT, DIJUN_FP_OP_ENROLL_START, 0u, 0, &fin, sizeof(fin));
    bridge_diag_log(b, "enroll_reject sched=%llu reason=%s",
                    (unsigned long long)schedule_id, reason ? reason : "reject");
}

/* Seal OHOS-aligned 69B HardwareAuthToken ONLY when presented with a genuine
 * non-zero 32B MiTEE TA HMAC from DIJUN_GHAL_EVT_AUTH_SUCCEEDED.
 * Enforces strict challenge binding, authenticator_type check, and 128-entry
 * SHA-256 anti-replay protection (blocks stale 69B HAT reuse). */
static bool seal_verified_hw_token(struct dijun_fp_bridge *b,
                                   uint64_t challenge,
                                   uint64_t expected_ta_challenge,
                                   uint32_t user_id,
                                   uint64_t template_id,
                                   const uint8_t raw_ta_hat[69],
                                   struct dijun_hw_auth_token *out_tok,
                                   const char **out_reason)
{
    if (out_reason) *out_reason = NULL;
    if (!b || !raw_ta_hat || !out_tok || template_id == 0ULL) {
        if (out_reason) *out_reason = "hat_null";
        return false;
    }
    /* Verify MiTEE TA HAT carries version 0 and non-zero 32B HMAC */
    if (raw_ta_hat[0] != 0u) {
        if (out_reason) *out_reason = "hat_bad_ver";
        return false;
    }
    if (!has_nonzero_bytes(raw_ta_hat + 37u, 32u)) {
        if (out_reason) *out_reason = "hat_zero_mac";
        return false;
    }
    if (memcmp(raw_ta_hat + 37u, "DJFFW4", 6u) == 0) {
        if (out_reason) *out_reason = "hat_fail_tag";
        return false;
    }

    /* Verify authenticator_type is FINGERPRINT (OHOS=4 or Android HW_AUTH_FINGERPRINT=2 / BE) */
    uint32_t ta_type = 0u;
    memcpy(&ta_type, raw_ta_hat + 25u, sizeof(ta_type));
    if (ta_type != 2u && ta_type != 0x02000000u && ta_type != 4u && ta_type != 0x04000000u) {
        bridge_diag_log(b, "hat_reject_bad_type type=0x%x", ta_type);
        if (out_reason) *out_reason = "hat_bad_type";
        return false;
    }

    /* Strict challenge binding: reject mismatched non-zero TA challenge */
    uint64_t ta_chal = 0ULL;
    memcpy(&ta_chal, raw_ta_hat + 1u, sizeof(ta_chal));
    uint64_t check_chal = expected_ta_challenge ? expected_ta_challenge : challenge;
    if (check_chal != 0ULL && ta_chal != 0ULL &&
        ta_chal != check_chal && bswap64_u64(ta_chal) != check_chal) {
        bridge_diag_log(b, "hat_reject_challenge_mismatch expect=%llu got=%llu",
                        (unsigned long long)check_chal, (unsigned long long)ta_chal);
        if (out_reason) *out_reason = "hat_challenge_mismatch";
        return false;
    }

    /* Anti-replay: reject any previously consumed 69B MiTEE TA HardwareAuthToken */
    uint8_t hat_digest[32];
    dijun_sha256(raw_ta_hat, 69u, hat_digest);
    uint32_t check_cnt = b->seen_ta_hat_cnt < DIJUN_FP_HAT_REPLAY_RING
                         ? b->seen_ta_hat_cnt
                         : DIJUN_FP_HAT_REPLAY_RING;
    for (uint32_t i = 0u; i < check_cnt; ++i) {
        uint8_t diff = 0u;
        for (size_t k = 0u; k < 32u; ++k) {
            diff |= (uint8_t)(b->seen_ta_hat_hashes[i][k] ^ hat_digest[k]);
        }
        if (diff == 0u) {
            wipe_bytes(hat_digest, sizeof(hat_digest));
            bridge_diag_log(b, "hat_reject_replay_blocked");
            if (out_reason) *out_reason = "hat_replay_blocked";
            return false;
        }
    }
    memcpy(b->seen_ta_hat_hashes[b->seen_ta_hat_head], hat_digest, 32u);
    b->seen_ta_hat_head = (b->seen_ta_hat_head + 1u) % DIJUN_FP_HAT_REPLAY_RING;
    if (b->seen_ta_hat_cnt < DIJUN_FP_HAT_REPLAY_RING) {
        b->seen_ta_hat_cnt++;
    }
    wipe_bytes(hat_digest, sizeof(hat_digest));

    uint8_t combined_key[64];
    memcpy(combined_key, b->hmac_key, 32u);
    memcpy(combined_key + 32u, raw_ta_hat + 37u, 32u);
    uint8_t derived_key[32];
    dijun_sha256(combined_key, sizeof(combined_key), derived_key);
    wipe_bytes(combined_key, sizeof(combined_key));

    memset(out_tok, 0, sizeof(*out_tok));
    out_tok->version            = 0u;
    out_tok->challenge          = challenge;
    out_tok->user_id            = ((uint64_t)(user_id ? user_id : 100u) << 32) | 0x4650ULL;
    out_tok->authenticator_id   = template_id;
    out_tok->authenticator_type = 4u; /* OHOS FINGERPRINT */
    out_tok->timestamp_ms       = mono_ms_now();
    dijun_fp_sign_hw_auth_token(derived_key, out_tok);
    wipe_bytes(derived_key, sizeof(derived_key));
    if (!has_nonzero_bytes(out_tok->hmac, 32u)) {
        if (out_reason) *out_reason = "hat_seal_err";
        return false;
    }
    return true;
}

#define DIJUN_SMART_AOD_STATE_PATH_DEFAULT "/data/vendor/dijun/smart_aod.state"
#define DIJUN_SMART_AOD_STATE_ENV_PATH     "DIJUN_SMART_AOD_STATE_PATH"

bool dijun_fp_read_prox_occluded(const char *smart_aod_state_path)
{
    const char *p = (smart_aod_state_path && smart_aod_state_path[0] == '/')
                        ? smart_aod_state_path : getenv(DIJUN_SMART_AOD_STATE_ENV_PATH);
#ifndef DIJUN_HOST_TEST_BUILD
    if (!p || p[0] != '/') p = DIJUN_SMART_AOD_STATE_PATH_DEFAULT;
#else
    if (!p || p[0] != '/') return false;
#endif
    int fd = open(p, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return false;
    struct stat sb;
    char buf[2048];
    size_t off = 0u;
    bool ok = (fstat(fd, &sb) == 0 && S_ISREG(sb.st_mode));
    while (ok && off < sizeof(buf) - 1u) {
        ssize_t n = read(fd, buf + off, sizeof(buf) - 1u - off);
        if (n < 0) { if (errno == EINTR) continue; ok = false; break; }
        if (n == 0) break;
        off += (size_t)n;
    }
    close(fd);
    if (!ok || off == 0u || memchr(buf, '\0', off) != NULL) return false;
    buf[off] = '\0';
    for (const char *cur = buf; *cur; ) {
        const char *eol = strchr(cur, '\n');
        size_t len = eol ? (size_t)(eol - cur) : strlen(cur);
        while (len > 0u && (*cur == ' ' || *cur == '\t')) { cur++; len--; }
        if (len > 16u && strncmp(cur, "pocket_occluded=", 16u) == 0) {
            char *ep = NULL;
            long v = strtol(cur + 16u, &ep, 10);
            return (ep != cur + 16u && v != 0L);
        }
        if (!eol) break;
        cur = eol + 1;
    }
    return false;
}

bool dijun_fp_should_publish_speculative_early_preon(uint32_t enrolled_cnt, bool active_op,
                                                     uint16_t op_kind, bool locked_out,
                                                     int32_t screen_state,
                                                     bool blind_unlock_effective, bool prox_occluded)
{
    if (enrolled_cnt == 0u || !active_op || locked_out || prox_occluded) return false;
    if (op_kind != DIJUN_FP_OP_AUTHENTICATE && op_kind != DIJUN_FP_OP_IDENTIFY) return false;
    if (screen_state == 0 && !blind_unlock_effective) return false;
    return true;
}

static void fp_spec_preon_pub_locked(struct dijun_fp_bridge *b, const char *src)
{
    if (!b || !b->op.active || (b->early_preon_spec_active && b->early_preon_spec_op_gen == b->op_gen)) return;
    uint32_t enrolled_cnt = 0u;
    for (int i = 0; i < DIJUN_MAX_FP_TEMPLATES; ++i) { if (b->tmpls[i].valid) enrolled_cnt++; }
    refresh_lockout_locked(b);
    bool locked_out = (b->templates_locked != 0u || b->remain_attempts <= 0 || b->lockout_ms > 0);
    bool blind_ok = (b->screen_state == 0) ? is_blind_unlock_effective_locked(b, NULL) : true;
    bool prox = dijun_fp_read_prox_occluded(NULL);
    if (!dijun_fp_should_publish_speculative_early_preon(enrolled_cnt, b->op.active, b->op.op_kind,
                                                         locked_out, b->screen_state, blind_ok, prox)) {
        if (prox) bridge_diag_log(b, "early_preon_speculative_blocked reason=prox_occluded src=%s", src);
        return;
    }
    if (b->early_preon_page == NULL) b->early_preon_page = fp_bridge_open_early_preon_page();
    if (b->early_preon_page != NULL &&
        dijun_fod_early_preon_publish_ex(b->early_preon_page, b->op.schedule_id, 0ULL,
                                         DIJUN_FOD_EARLY_PREON_FLAG_SPECULATIVE) == 0) {
        b->early_preon_spec_active   = true;
        b->early_preon_spec_op_gen   = b->op_gen;
        b->early_preon_spec_sched_id = b->op.schedule_id;
        bridge_diag_log(b, "early_preon_speculative_pub src=%s sched=%llu",
                        src, (unsigned long long)b->op.schedule_id);
    }
}

/* Asynchronous callback invoked by goodix_us_hal_client (NEVER holds hal->mu) */
static void bridge_on_hal_event(void *user_ctx, const struct dijun_goodix_hal_evt *gev)
{
    struct dijun_fp_bridge *b = (struct dijun_fp_bridge *)user_ctx;
    if (!b || !gev) {
        return;
    }

    bool need_revoke_chal  = false;
    bool need_cancel_hal   = false;
    bool need_disarm_fod   = false;
    bool need_rearm_ext    = false;
    pthread_mutex_lock(&b->mu);

    switch (gev->type) {
    case DIJUN_GHAL_EVT_ACQUIRED: {
        /* Official AOSP android.hardware.biometrics.fingerprint.AcquiredInfo (V1..V4):
         * 0=UNKNOWN, 1=GOOD, 2=PARTIAL, 3=INSUFFICIENT, 4=SENSOR_DIRTY, 5=TOO_SLOW,
         * 6=TOO_FAST, 7=VENDOR (remapped to 1000+vendorCode), 8=START, 9=TOO_DARK,
         * 10=TOO_BRIGHT, 11=IMMOBILE, 12=RETRYING_CAPTURE. */
        const char *acq_kind = "other";
        switch (gev->code) {
        case 0:    acq_kind = "unknown"; break;
        case 1:    acq_kind = "good"; break;
        case 2:    acq_kind = "partial"; break;
        case 3:    acq_kind = "insufficient"; break;
        case 4:    acq_kind = "dirty"; break;
        case 5:    acq_kind = "too_slow"; break;
        case 6:    acq_kind = "too_fast"; break;
        case 8:    acq_kind = "start"; break;
        case 9:    acq_kind = "too_dark"; break;
        case 10:   acq_kind = "too_bright"; break;
        case 11:   acq_kind = "immobile"; break;
        case 12:   acq_kind = "retrying_capture"; break;
        case 1000: acq_kind = "hal_idle"; break;
        case 1021: acq_kind = "hal_workmode"; break;
        default:   break;
        }
        bridge_diag_log(b, "hal_acquired op=0x%04x active=%d code=%d kind=%s",
                        (unsigned)b->op.op_kind, b->op.active ? 1 : 0, gev->code, acq_kind);
        if (!b->op.active) {
            if (gev->code == 1022) {
                b->early_1022_seen = true;
                b->early_1022_ms   = mono_ms_now();
            } else if (gev->code == 1023 || gev->code == 1 || gev->code == 1000) {
                b->early_1022_seen = false;
                b->early_1022_ms   = 0ULL;
            }
        }
        if (b->op.active &&
            (b->op.op_kind == DIJUN_FP_OP_AUTHENTICATE || b->op.op_kind == DIJUN_FP_OP_IDENTIFY)) {
            if (gev->code == 1021 || gev->code == 1 || gev->code == 8) {
                b->auth_workmode_seen     = true;
                b->auth_workmode_wd_armed = false;
                b->auth_workmode_press_deferred = false;
                if (!b->wd_recovering) {
                    b->wd_suppress_cancel_err = false;
                    b->wd_suppress_until_ms   = 0ULL;
                }
            } else if (gev->code == 1022) {
                b->auth_press_1022_active = true;
                b->auth_press_1022_ms     = mono_ms_now();
                fp_spec_preon_pub_locked(b, "acq_1022");
            } else if (gev->code == 1023) {
                bool was_deferred = b->auth_workmode_press_deferred;
                b->auth_press_1022_active = false;
                /* R12-P1: NEVER cancel speculative early_pre_on on acq_1023 lift;
                 * quick-tap ultrasonic unlock lifts right after capture while TEE
                 * matching is still in flight (covered by BRI==0 + 450ms hard TTL). */
                if (was_deferred && b->auth_workmode_wd_armed) {
                    wake_bridge_loop_locked(b);
                }
            } else if (gev->code == 6 || gev->code == 2 || gev->code == 3 ||
                       gev->code == 4 || gev->code == 5 || gev->code == 9 ||
                       gev->code == 10 || gev->code == 11) {
                /* R12-P1: Capture aborted / too_fast before TEE match -> revoke immediately */
                fp_spec_preon_cancel_locked(b, acq_kind);
            }
            if (gev->code == 1000 && b->mfp_aidl_ready != 0u && b->auth_hal_idle_rearms < 2u) {
                b->auth_hal_idle_rearms++;
                need_rearm_ext = true;
            }
        }
        if (b->op.active && b->op.op_kind == DIJUN_FP_OP_ENROLL_START && gev->code == 11) {
            struct dijun_fp_async_evt tip_same;
            memset(&tip_same, 0, sizeof(tip_same));
            tip_same.evt_kind           = DIJUN_FP_EVT_TIP;
            tip_same.result_or_tip_code = DIJUN_FP_TIP_OHOS_SAME_FINGER_AREA;
            tip_same.schedule_id        = b->op.schedule_id;
            tip_same.remain_attempts    = b->remain_attempts;
            tip_same.oled_hbm_spot      = 0u;
            (void)send_frame_fd(b->op.owner_fd, DIJUN_MSG_ASYNC_EVT,
                                DIJUN_FP_OP_ENROLL_START, 0u, 0, &tip_same, sizeof(tip_same));
        }
        break;
    }

    case DIJUN_GHAL_EVT_REMOVED: {
        /* FP-BUG-05: Keep local v2 template table consistent on async HAL template removal */
        if (gev->hw_fid != 0u) {
            bool dirty = false;
            for (int i = 0; i < DIJUN_MAX_FP_TEMPLATES; ++i) {
                if (b->tmpls[i].valid && b->tmpls[i].hw_fid == gev->hw_fid) {
                    wipe_bytes(&b->tmpls[i], sizeof(b->tmpls[i]));
                    dirty = true;
                }
            }
            bridge_diag_log(b, "hal_removed hw_fid=%u matched=%d", gev->hw_fid, dirty ? 1 : 0);
            if (dirty) {
                save_state_locked(b);
            }
        }
        break;
    }

    case DIJUN_GHAL_EVT_ENUMERATED: {
        /* Reconcile local v2 mapping table against hardware TA's actual enrolled fids.
         * Defensive guard: if TA transiently reports 0 items while local v2 table is non-empty,
         * keep local entries rather than silently wiping persisted mappings (real deletions come
         * through DIJUN_FP_OP_DELETE / DIJUN_GHAL_EVT_REMOVED or non-empty TA mismatch). */
        uint32_t local_valid = 0u;
        uint32_t pruned = 0u;
        bool kept_on_empty = false;
        for (int i = 0; i < DIJUN_MAX_FP_TEMPLATES; ++i) {
            if (b->tmpls[i].valid) local_valid++;
        }
        if (gev->enum_count == 0u && local_valid > 0u) {
            kept_on_empty = true;
        } else {
            for (int i = 0; i < DIJUN_MAX_FP_TEMPLATES; ++i) {
                if (!b->tmpls[i].valid) continue;
                bool exists_in_ta = false;
                for (uint32_t k = 0; k < gev->enum_count; ++k) {
                    if (gev->enum_fids[k] == b->tmpls[i].hw_fid) {
                        exists_in_ta = true;
                        break;
                    }
                }
                if (!exists_in_ta) {
                    wipe_bytes(&b->tmpls[i], sizeof(b->tmpls[i]));
                    pruned++;
                }
            }
        }
        bridge_diag_log(b, "hal_enumerated ta_cnt=%u local_before=%u pruned=%u kept_on_empty=%d",
                        gev->enum_count, local_valid, pruned, kept_on_empty ? 1 : 0);
        if (pruned > 0u) {
            save_state_locked(b);
        }
        if (gev->enum_count > 0u) {
            uint32_t copy_cnt = (gev->enum_count > 16u) ? 16u : gev->enum_count;
            memset(b->ta_enum_fids, 0, sizeof(b->ta_enum_fids));
            for (uint32_t k = 0u; k < copy_cnt; ++k) {
                b->ta_enum_fids[k] = gev->enum_fids[k];
            }
            b->ta_enum_count = copy_cnt;
            b->ta_enum_valid = true;
            if (b->auth_tmpls_valid) {
                reconcile_cached_tmpls_locked(b, NULL, NULL);
            }
        }
        break;
    }

    case DIJUN_GHAL_EVT_ENROLL_PROGRESS: {
        if (!b->op.active || b->op.op_kind != DIJUN_FP_OP_ENROLL_START) {
            break;
        }
        /* Fail-Closed BEFORE emitting 100% tip when terminal event reports hw_fid == 0 or slots_full */
        struct fp_template_rec *term_slot = NULL;
        if (gev->remaining == 0u) {
            if (gev->hw_fid == 0u) {
                int owner_fd = b->op.owner_fd;
                uint64_t rej_sched = b->op.schedule_id;
                bridge_diag_log(b, "enroll_reject reason=hw_fid_zero sched=%llu rem=%u",
                                (unsigned long long)rej_sched, gev->remaining);
                need_revoke_chal = true;
                need_disarm_fod  = true;
                clear_active_op_locked(b);
                emit_enroll_reject_locked(b, owner_fd, rej_sched, "hw_fid_zero");
                break;
            }
            for (int i = 0; i < DIJUN_MAX_FP_TEMPLATES; ++i) {
                if (b->tmpls[i].valid && b->tmpls[i].hw_fid == gev->hw_fid) {
                    term_slot = &b->tmpls[i];
                    break;
                }
            }
            if (!term_slot) {
                for (int i = 0; i < DIJUN_MAX_FP_TEMPLATES; ++i) {
                    if (!b->tmpls[i].valid) {
                        term_slot = &b->tmpls[i];
                        break;
                    }
                }
            }
            if (!term_slot) {
                int owner_fd = b->op.owner_fd;
                uint64_t rej_sched = b->op.schedule_id;
                need_revoke_chal = true;
                need_disarm_fod  = true;
                clear_active_op_locked(b);
                emit_enroll_reject_locked(b, owner_fd, rej_sched, "slots_full");
                break;
            }
        }
        if (b->op.initial_hw_rem == 0u) {
            uint32_t rem_plus_one = (gev->remaining < UINT32_MAX) ? (gev->remaining + 1u) : UINT32_MAX;
            b->op.initial_hw_rem = (rem_plus_one > b->op.total_steps)
                                   ? rem_plus_one
                                   : b->op.total_steps;
            if (b->op.initial_hw_rem == 0u) b->op.initial_hw_rem = 4u;
        }
        uint32_t denom = b->op.initial_hw_rem;
        uint32_t rem_s = gev->remaining < denom ? gev->remaining : (denom - 1u);
        uint32_t rem_pct = (gev->remaining == 0u) ? 0u : (uint32_t)(((uint64_t)rem_s * 100ULL) / (uint64_t)denom);
        if (gev->remaining > 0u && rem_pct == 0u) {
            rem_pct = 1u; /* Never report 100% progress while samples remain */
        }
        snprintf(b->last_enroll_progress, sizeof(b->last_enroll_progress),
                 "{\"enrollPercentage\":%u,\"remainingSamples\":%u}",
                 100u - rem_pct, gev->remaining);

        struct dijun_fp_async_evt tip;
        memset(&tip, 0, sizeof(tip));
        tip.evt_kind           = DIJUN_FP_EVT_TIP;
        tip.result_or_tip_code = DIJUN_FP_TIP_OHOS_ENROLL_PROGRESS; /* 10005: a11y %, enroll vibrator, RefreshActivity */
        tip.schedule_id        = b->op.schedule_id;
        tip.remaining_pct      = rem_pct;
        tip.remaining_samples  = gev->remaining;
        tip.remain_attempts    = b->remain_attempts;
        tip.oled_hbm_spot      = 0u;
        (void)send_frame_fd(b->op.owner_fd, DIJUN_MSG_ASYNC_EVT, DIJUN_FP_OP_ENROLL_START, 0u, 0, &tip, sizeof(tip));
        bridge_diag_log(b, "enroll_progress sched=%llu hw_fid=%u rem=%u pct=%u",
                        (unsigned long long)b->op.schedule_id, gev->hw_fid, gev->remaining, 100u - rem_pct);

        if (gev->remaining == 0u) {
            /* R3.2-B Stage B: Do NOT fire revokeChallenge + fod_disarm_idle 1ms after rem=0 while
             * the user's finger is still pressing the ultrasonic sensor! Goodix UsFingerprintCore
             * notifies rem=0 BEFORE async onEnrollSaveTemplateEnd/doCancel/onEnrollStop/onEnrollUpEvt;
             * premature revokeChallenge(1000/15) wedges Goodix TA so subsequent authenticate() fails
             * silently with zero code=1021 (hal_workmode). Arm deferred cleanup until finger lifts
             * plus settle window (bounded by post_enroll_max_wait_ms). */
            uint64_t done_now = mono_ms_now();
            b->pending_post_enroll_cleanup = true;
            b->post_enroll_first_auth      = true;
            b->post_enroll_hal_gen         = b->hal_gen;
            b->post_enroll_op_gen          = b->op_gen;
            b->post_enroll_done_ms         = done_now;
            b->post_enroll_lift_ms         = b->finger_down ? 0ULL : done_now;
            if (b->running && b->wake_pipe[1] >= 0) {
                uint8_t wb = 1u;
                ssize_t ignored = write(b->wake_pipe[1], &wb, 1u);
                (void)ignored;
            }
            struct fp_template_rec *slot = term_slot;
            if (b->next_fp_tid == 0ULL) {
                b->next_fp_tid = 1ULL;
            }
            slot->valid            = true;
            slot->user_id          = b->op.user_id ? b->op.user_id : 100u;
            slot->hw_fid           = gev->hw_fid;
            slot->template_id      = b->next_fp_tid++;
            b->remain_attempts     = DIJUN_FP_MAX_ATTEMPTS;
            b->lockout_ms          = 0;
            b->lockout_until_ms    = 0ULL;
            b->lockout_set_boot_ms = 0ULL;
            b->templates_locked    = 0u;
            if (b->auth_tmpls_valid && b->auth_tmpl_count < 8u) {
                bool dup_tid = false;
                for (uint32_t k = 0u; k < b->auth_tmpl_count; ++k) {
                    if (b->auth_tmpl_ids[k] == slot->template_id) {
                        dup_tid = true;
                        break;
                    }
                }
                if (!dup_tid) {
                    b->auth_tmpl_ids[b->auth_tmpl_count++] = slot->template_id;
                }
            }
            if (b->ta_enum_valid && b->ta_enum_count < 16u) {
                bool dup_fid = false;
                for (uint32_t k = 0u; k < b->ta_enum_count; ++k) {
                    if (b->ta_enum_fids[k] == slot->hw_fid) {
                        dup_fid = true;
                        break;
                    }
                }
                if (!dup_fid) {
                    b->ta_enum_fids[b->ta_enum_count++] = slot->hw_fid;
                }
            }

            struct dijun_fp_async_evt fin;
            memset(&fin, 0, sizeof(fin));
            fin.evt_kind                      = DIJUN_FP_EVT_RESULT;
            fin.result_or_tip_code            = 0;
            fin.schedule_id                   = b->op.schedule_id;
            fin.template_id                   = slot->template_id;
            fin.remaining_pct                 = 0u;
            fin.remain_attempts               = b->remain_attempts;
            fin.oled_hbm_spot                 = 0u;
            fin.auth_token.version            = 0u;
            fin.auth_token.challenge          = b->op.challenge;
            fin.auth_token.user_id            = ((uint64_t)slot->user_id << 32) | 0x4650ULL;
            fin.auth_token.authenticator_id   = slot->template_id;
            fin.auth_token.authenticator_type = 4u;
            fin.auth_token.timestamp_ms       = mono_ms_now();
            dijun_fp_sign_hw_auth_token(b->hmac_key, &fin.auth_token);
            save_state_locked(b);

            int owner_fd = b->op.owner_fd;
            uint64_t done_sched = b->op.schedule_id;
            clear_active_op_locked(b);
            (void)send_frame_fd(owner_fd, DIJUN_MSG_ASYNC_EVT, DIJUN_FP_OP_ENROLL_START, 0u, 0, &fin, sizeof(fin));
            bridge_diag_log(b, "enroll_hw_ok sched=%llu uid=%u hw_fid=%u tid=%llu",
                            (unsigned long long)done_sched, slot->user_id,
                            slot->hw_fid, (unsigned long long)slot->template_id);
        }
        break;
    }

    case DIJUN_GHAL_EVT_AUTH_SUCCEEDED: {
        if (!b->op.active ||
            (b->op.op_kind != DIJUN_FP_OP_AUTHENTICATE && b->op.op_kind != DIJUN_FP_OP_IDENTIFY)) {
            break;
        }
        refresh_lockout_locked(b);
        if (b->templates_locked || b->remain_attempts <= 0 || b->lockout_ms > 0) {
            int owner_fd = b->op.owner_fd;
            uint16_t op_kind = b->op.op_kind;
            uint64_t sched_id = b->op.schedule_id;
            uint32_t op_uid = resolve_op_uid_locked(b);
            need_cancel_hal = (b->mfp_aidl_ready != 0u);
            need_disarm_fod = true;
            clear_active_op_locked(b);
            emit_auth_reject_locked(b, owner_fd, op_kind, sched_id, op_uid, false, "locked_before_match");
            break;
        }

        const struct fp_template_rec *matched = NULL;
        uint32_t local_valid = 0u;
        bool fid_found_any = false;
        for (int i = 0; i < DIJUN_MAX_FP_TEMPLATES; ++i) {
            if (!b->tmpls[i].valid) continue;
            local_valid++;
            if (gev->hw_fid == 0u || b->tmpls[i].hw_fid != gev->hw_fid) {
                continue;
            }
            fid_found_any = true;
            if (b->op.op_kind == DIJUN_FP_OP_AUTHENTICATE && b->op.template_count > 0u) {
                bool allowed = false;
                for (uint32_t k = 0; k < b->op.template_count && k < 8u; ++k) {
                    if (b->op.template_ids[k] == b->tmpls[i].template_id) {
                        allowed = true;
                        break;
                    }
                }
                if (!allowed) continue;
            }
            matched = &b->tmpls[i];
            break;
        }

        struct dijun_hw_auth_token sealed_tok;
        memset(&sealed_tok, 0, sizeof(sealed_tok));
        const char *reject_sub = NULL;
        if (gev->hw_fid == 0u) {
            reject_sub = "fid_zero";
        } else if (!matched) {
            if (local_valid == 0u) {
                reject_sub = "local_table_empty";
            } else if (fid_found_any) {
                reject_sub = "tid_not_in_allowed_list";
            } else {
                reject_sub = "fid_not_in_table";
            }
        } else if (!gev->has_hat) {
            reject_sub = "missing_hw_hat";
        } else if (!seal_verified_hw_token(b, b->op.challenge, b->op.ta_expected_challenge,
                                           matched->user_id,
                                           matched->template_id, gev->raw_hat,
                                           &sealed_tok, &reject_sub)) {
            if (!reject_sub) {
                reject_sub = "hat_seal_err";
            }
        }
        if (reject_sub != NULL) {
            int owner_fd = b->op.owner_fd;
            uint16_t op_kind = b->op.op_kind;
            uint64_t sched_id = b->op.schedule_id;
            uint32_t op_uid = resolve_op_uid_locked(b);
            uint32_t req_tcnt = b->op.template_count;
            bridge_diag_log(b, "auth_reject_detail sched=%llu hw_fid=%u local_cnt=%u req_tcnt=%u has_hat=%d sub=%s",
                            (unsigned long long)sched_id, gev->hw_fid, local_valid, req_tcnt,
                            gev->has_hat ? 1 : 0, reject_sub);
            need_cancel_hal = (b->mfp_aidl_ready != 0u);
            need_disarm_fod = true;
            clear_active_op_locked(b);
            emit_auth_reject_locked(b, owner_fd, op_kind, sched_id, op_uid, true, reject_sub);
            break;
        }

        int32_t prev_remain     = b->remain_attempts;
        int32_t prev_lockout_ms = b->lockout_ms;
        b->remain_attempts      = DIJUN_FP_MAX_ATTEMPTS;
        b->lockout_ms           = 0;
        b->lockout_until_ms     = 0ULL;
        b->lockout_set_boot_ms  = 0ULL;
        b->hw_lockout_dirty     = false;
        b->last_matched_tid     = matched->template_id;
        b->mpay_host_unlocked   = true;

        bool need_mpay_sync = (b->mpay_state_dir[0] != '\0');
        if (need_mpay_sync) {
            uint64_t new_mgen = __atomic_load_n(&b->mpay_unlocked_published_gen, __ATOMIC_RELAXED) + 1ULL;
            __atomic_store_n(&b->mpay_unlocked_published_gen, new_mgen, __ATOMIC_RELEASE);
            b->mpay_host_unlocked_dirty = true;
        }
        bool need_state_save = false;
        const char *state_save_mode = "skip_clean";
        if (b->state_dir[0] != '\0' && b->state_clean_or_loaded) {
            uint64_t cur_pub = __atomic_load_n(&b->state_save_published_gen, __ATOMIC_RELAXED);
            bool fields_changed = (prev_remain != DIJUN_FP_MAX_ATTEMPTS || prev_lockout_ms != 0);
            bool stale_marker = (b->persisted_lockout_marker_active && !fp_state_is_locked_now_locked(b));
            bool persist_pending = (stale_marker ||
                                    !b->state_persisted_valid ||
                                    b->state_save_dirty ||
                                    b->state_persisted_gen != cur_pub);
            if (fields_changed ||
                (persist_pending && (cur_pub == 0ULL || (stale_marker && b->state_persisted_gen == cur_pub)))) {
                __atomic_store_n(&b->state_save_published_gen, cur_pub + 1ULL, __ATOMIC_RELEASE);
                b->state_save_dirty = true;
                need_state_save = true;
            } else if (persist_pending) {
                b->state_save_dirty = true;
                need_state_save = true;
            } else {
                b->state_save_skips_clean++;
            }
        }

        struct dijun_fp_async_evt tip_down;
        memset(&tip_down, 0, sizeof(tip_down));
        tip_down.evt_kind           = DIJUN_FP_EVT_TIP;
        tip_down.result_or_tip_code = DIJUN_FP_TIP_OHOS_FINGER_DOWN;
        tip_down.schedule_id        = b->op.schedule_id;
        tip_down.oled_hbm_spot      = 0u;
        (void)send_frame_fd(b->op.owner_fd, DIJUN_MSG_ASYNC_EVT, b->op.op_kind, 0u, 0, &tip_down, sizeof(tip_down));

        struct dijun_fp_async_evt tip_res;
        memset(&tip_res, 0, sizeof(tip_res));
        tip_res.evt_kind           = DIJUN_FP_EVT_TIP;
        tip_res.result_or_tip_code = DIJUN_FP_TIP_OHOS_SINGLE_PRESS_RESULT;
        tip_res.schedule_id        = b->op.schedule_id;
        tip_res.template_id        = matched->template_id;
        tip_res.remaining_pct      = DIJUN_FP_ACQ_RES_SUCCESS;
        tip_res.remaining_samples  = matched->user_id ? matched->user_id : 100u;
        tip_res.remain_attempts    = 5;
        tip_res.oled_hbm_spot      = 0u;
        (void)send_frame_fd(b->op.owner_fd, DIJUN_MSG_ASYNC_EVT, b->op.op_kind, 0u, 0, &tip_res, sizeof(tip_res));

        struct dijun_fp_async_evt res;
        memset(&res, 0, sizeof(res));
        res.evt_kind           = DIJUN_FP_EVT_RESULT;
        res.result_or_tip_code = 0;
        res.schedule_id        = b->op.schedule_id;
        res.template_id        = matched->template_id;
        res.remain_attempts    = 5;
        res.oled_hbm_spot      = 0u;
        res.auth_token         = sealed_tok;
        int auth_owner_fd = b->op.owner_fd;
        uint16_t auth_op_kind = b->op.op_kind;
        uint64_t auth_sched = b->op.schedule_id;
        need_disarm_fod = true;
        b->early_preon_spec_active = false;
        b->early_preon_spec_op_gen = 0ULL;
        b->early_preon_spec_sched_id = 0ULL;
        clear_active_op_locked(b);
        int send_rc = send_frame_fd(auth_owner_fd, DIJUN_MSG_ASYNC_EVT, auth_op_kind, 0u, 0, &res, sizeof(res));
        wipe_bytes(&res, sizeof(res));
        if (send_rc != 0) {
            bridge_diag_log(b, "auth_succeeded_send_err sched=%llu rc=%d",
                            (unsigned long long)auth_sched, send_rc);
        }

        /* R11: Verified auth_succeeded -> non-blocking zero-AVC early PRE_ON wake signal
         * so composer_host can start OLED DDIC power-up (strictly BRI=0) in parallel with
         * useriam/Keyguard/PowerManager IPC. Never fires on reject/enroll/cancel. */
        if (b->early_preon_page == NULL) {
            b->early_preon_page = fp_bridge_open_early_preon_page();
        }
        if (b->early_preon_page != NULL) {
            if (dijun_fod_early_preon_publish(b->early_preon_page, auth_sched, 0ULL) == 0) {
                b->early_preon_published_cnt++;
            }
        }

        if (need_mpay_sync || need_state_save) {
            if (b->hal_work_running && !b->stop_flag) {
                if (need_state_save) {
                    state_save_mode = "async";
                }
                pthread_cond_signal(&b->hal_work_cv);
            } else {
                if (need_state_save) {
                    state_save_mode = "sync_fallback";
                }
                if (need_mpay_sync) {
                    (void)mpay_write_host_unlocked_sync_locked(b);
                }
                if (need_state_save) {
                    save_state_locked(b);
                }
            }
        }

        bridge_diag_log(b, "auth_succeeded sched=%llu uid=%u hw_fid=%u tid=%llu state_save=%s",
                        (unsigned long long)auth_sched, matched->user_id,
                        matched->hw_fid, (unsigned long long)matched->template_id,
                        state_save_mode);
        wipe_bytes(&sealed_tok, sizeof(sealed_tok));
        break;
    }

    case DIJUN_GHAL_EVT_AUTH_FAILED: {
        if (!b->op.active ||
            (b->op.op_kind != DIJUN_FP_OP_AUTHENTICATE && b->op.op_kind != DIJUN_FP_OP_IDENTIFY)) {
            break;
        }
        int owner_fd = b->op.owner_fd;
        uint16_t op_kind = b->op.op_kind;
        uint64_t sched_id = b->op.schedule_id;
        uint32_t op_uid = resolve_op_uid_locked(b);
        /* FP-BUG-01: OHOS UserAuth finishes scheduleId on OnResult(1) and schedules a fresh
         * Authenticate on retry, while Android ISession stays active after onAuthenticationFailed;
         * explicitly cancel the HAL session outside b->mu so retry never races ERROR_BUSY/CANCELED. */
        need_cancel_hal = (b->mfp_aidl_ready != 0u);
        need_disarm_fod = true;
        fp_spec_preon_cancel_locked(b, "auth_failed");
        clear_active_op_locked(b);
        b->early_1022_seen = false;
        b->early_1022_ms   = 0ULL;
        bridge_diag_log(b, "auth_failed sched=%llu uid=%u reason=hw_sensor_mismatch",
                        (unsigned long long)sched_id, op_uid);
        emit_auth_reject_locked(b, owner_fd, op_kind, sched_id, op_uid, true, "hw_sensor_mismatch");
        break;
    }

    case DIJUN_GHAL_EVT_LOCKOUT_TIMED:
    case DIJUN_GHAL_EVT_LOCKOUT_PERMANENT: {
        bool is_perm = (gev->type == DIJUN_GHAL_EVT_LOCKOUT_PERMANENT);
        b->remain_attempts     = 0;
        b->lockout_ms          = gev->code > 0 ? gev->code : DIJUN_FP_LOCKOUT_MS;
        b->lockout_set_boot_ms = mpay_boottime_ms_now();
        if (is_perm) {
            b->templates_locked = 1u;
            b->lockout_until_ms = 0ULL;
        } else {
            b->lockout_until_ms = mono_ms_now() + (uint64_t)b->lockout_ms;
        }
        b->hw_lockout_dirty = true;
        save_state_locked(b);
        if (b->op.active) {
            int owner_fd = b->op.owner_fd;
            uint16_t op_kind = b->op.op_kind;
            uint64_t sched_id = b->op.schedule_id;
            uint32_t op_uid = resolve_op_uid_locked(b);
            if (op_kind == DIJUN_FP_OP_ENROLL_START) {
                need_revoke_chal = true;
            }
            need_cancel_hal = (b->mfp_aidl_ready != 0u);
            need_disarm_fod = true;
            clear_active_op_locked(b);
            emit_auth_reject_locked(b, owner_fd, op_kind, sched_id, op_uid, false, "hw_lockout");
        }
        break;
    }

    case DIJUN_GHAL_EVT_ERROR: {
        if (!b->op.active) {
            bridge_diag_log(b, "hal_error_idle code=%d", gev->code);
            break;
        }
        if (gev->code == 5 && b->wd_suppress_cancel_err &&
            b->op_gen == b->wd_recovering_op_gen) {
            uint64_t now_err = mono_ms_now();
            if (b->wd_recovering || now_err <= b->wd_suppress_until_ms) {
                bridge_diag_log(b, "hal_error_suppressed op=0x%04x sched=%llu code=%d op_gen=%llu recovering=%d",
                                (unsigned)b->op.op_kind, (unsigned long long)b->op.schedule_id,
                                gev->code, (unsigned long long)b->op_gen,
                                b->wd_recovering ? 1 : 0);
                b->wd_err5_suppressed     = true;
                b->wd_suppress_cancel_err = false;
                b->wd_suppress_until_ms   = 0ULL;
                break;
            }
            b->wd_suppress_cancel_err = false;
            b->wd_suppress_until_ms   = 0ULL;
        }
        if (b->op.op_kind == DIJUN_FP_OP_ENROLL_START) {
            need_revoke_chal = true;
        }
        need_disarm_fod = true;
        int err_owner_fd = b->op.owner_fd;
        uint16_t err_op_kind = b->op.op_kind;
        uint64_t err_sched = b->op.schedule_id;
        uint32_t err_uid = resolve_op_uid_locked(b);
        bridge_diag_log(b, "hal_error op=0x%04x sched=%llu code=%d",
                        (unsigned)err_op_kind, (unsigned long long)err_sched, gev->code);
        clear_active_op_locked(b);
        b->early_1022_seen = false;
        b->early_1022_ms   = 0ULL;
        if (gev->code == 5) {
            /* FINGERPRINT_ERROR_CANCELED */
            struct dijun_fp_async_evt ev;
            memset(&ev, 0, sizeof(ev));
            ev.evt_kind           = DIJUN_FP_EVT_RESULT;
            ev.result_or_tip_code = 2;
            ev.schedule_id        = err_sched;
            ev.remain_attempts    = b->remain_attempts;
            ev.oled_hbm_spot      = 0u;
            (void)send_frame_fd(err_owner_fd, DIJUN_MSG_ASYNC_EVT, err_op_kind, 0u, 0, &ev, sizeof(ev));
        } else if (err_op_kind == DIJUN_FP_OP_ENROLL_START) {
            emit_enroll_reject_locked(b, err_owner_fd, err_sched, "hw_error");
        } else {
            emit_auth_reject_locked(b, err_owner_fd, err_op_kind, err_sched,
                                    err_uid, false, "hw_error");
        }
        break;
    }

    default:
        break;
    }

    /* R3 Fix 4(a): NEVER invoke synchronous Binder transact(cancel/revokeChallenge/extCmd) inline
     * inside bridge_on_hal_event() (runs on mfp-daemon ISessionCallback thread with cb_inflight>0).
     * Reentrant callback calls can deadlock mfp-daemon ISession (2.5s generateChallenge timeout)
     * and self-deadlock dijun_goodix_hal_close(). Offload to bridge_event_loop via wake_pipe. */
    if ((need_cancel_hal || need_revoke_chal || need_disarm_fod || need_rearm_ext) && b->hal != NULL) {
        if (b->pending_cb_hal_gen != b->hal_gen || b->pending_cb_op_gen != b->op_gen) {
            b->pending_cb_cancel_hal    = false;
            b->pending_cb_revoke_chal   = false;
            b->pending_cb_disarm_fod    = false;
            b->pending_cb_rearm_fod_ext = false;
            b->pending_cb_hal_gen       = b->hal_gen;
            b->pending_cb_op_gen        = b->op_gen;
        }
        if (need_cancel_hal) {
            b->pending_cb_cancel_hal = true;
        }
        if (need_revoke_chal) {
            b->pending_cb_revoke_chal = true;
        }
        if (need_disarm_fod) {
            b->pending_cb_disarm_fod = true;
        }
        if (need_rearm_ext) {
            b->pending_cb_rearm_fod_ext = true;
        }
        if (b->running && b->wake_pipe[1] >= 0) {
            uint8_t wb = 1u;
            ssize_t ignored = write(b->wake_pipe[1], &wb, 1u);
            (void)ignored;
        }
    }
    pthread_mutex_unlock(&b->mu);
}

static void clear_pending_q_cancel_locked(struct dijun_fp_bridge *b)
{
    if (!b) return;
    b->pending_q_cancel_hal    = false;
    b->pending_q_cancel_ptr_up = false;
    b->pending_q_cancel_revoke = false;
    b->pending_q_cancel_op_gen = 0ULL;
}

static bool pending_q_cancel_is_expired_locked(const struct dijun_fp_bridge *b)
{
    if (!b || !b->pending_q_cancel_hal) {
        return false;
    }
    return (b->pending_q_cancel_hal_gen != b->hal_gen) ||
           (b->pending_q_cancel_op_gen != 0ULL &&
            b->pending_q_cancel_op_gen < b->hal_dispatched_op_gen);
}

static bool pending_q_cancel_can_flush_locked(const struct dijun_fp_bridge *b)
{
    if (!b || b->wd_recovering || !b->pending_q_cancel_hal ||
        pending_q_cancel_is_expired_locked(b)) {
        return false;
    }
    if (!b->op.active) {
        return true;
    }
    return (b->pending_q_cancel_op_gen != 0ULL) &&
           (b->pending_q_cancel_op_gen < b->op_gen) &&
           (b->hal_dispatched_op_gen <= b->pending_q_cancel_op_gen);
}

static void drain_pending_cb_hal_cleanup(struct dijun_fp_bridge *b)
{
    if (!b) return;
    struct dijun_goodix_hal *hal = NULL;
    bool do_cancel       = false;
    bool do_revoke       = false;
    bool do_disarm       = false;
    bool do_disarm_press = false;
    bool do_rearm_ext    = false;
    bool do_post_enroll  = false;
    bool post_lifted     = false;
    uint64_t post_wait_ms = 0ULL;
    bool do_pin_reset    = false;
    uint32_t pin_reset_uid = 100u;
    uint8_t  pin_reset_key[32];
    uint32_t orphan_fids[8];
    uint32_t orphan_cnt  = 0u;
    bool do_screen_state = false;
    bool screen_on_val   = false;
    bool do_q_cancel     = false;
    bool do_q_cancel_up  = false;
    bool do_q_cancel_rev = false;
    bool do_q_ptr_up     = false;
    memset(pin_reset_key, 0, sizeof(pin_reset_key));
    memset(orphan_fids, 0, sizeof(orphan_fids));

    pthread_mutex_lock(&b->mu);
    if (b->wd_recovering) {
        pthread_mutex_unlock(&b->mu);
        return;
    }
    if (b->pending_cb_cancel_hal || b->pending_cb_revoke_chal ||
        b->pending_cb_disarm_fod || b->pending_cb_rearm_fod_ext) {
        if (b->hal != NULL &&
            b->pending_cb_hal_gen == b->hal_gen &&
            b->pending_cb_op_gen == b->op_gen) {
            if (!b->op.active) {
                do_cancel = b->pending_cb_cancel_hal;
                do_revoke = b->pending_cb_revoke_chal;
                do_disarm = b->pending_cb_disarm_fod;
                if (do_cancel || (do_disarm && !b->finger_down)) {
                    if (do_disarm && !b->finger_down) {
                        do_disarm_press = true;
                        b->hal_ptr_down_hw_active = false;
                    }
                    b->hal_ptr_down_sent = false;
                }
            } else if (b->pending_cb_rearm_fod_ext &&
                       (b->op.op_kind == DIJUN_FP_OP_AUTHENTICATE ||
                        b->op.op_kind == DIJUN_FP_OP_IDENTIFY)) {
                do_rearm_ext = true;
            }
        }
        b->pending_cb_cancel_hal    = false;
        b->pending_cb_revoke_chal   = false;
        b->pending_cb_disarm_fod    = false;
        b->pending_cb_rearm_fod_ext = false;
    }

    if (b->pending_post_enroll_cleanup) {
        if (b->hal == NULL ||
            b->post_enroll_hal_gen != b->hal_gen ||
            b->post_enroll_op_gen != b->op_gen ||
            b->op.active) {
            b->pending_post_enroll_cleanup = false;
        } else {
            uint64_t now = mono_ms_now();
            bool lifted = !b->finger_down;
            if (lifted && b->post_enroll_lift_ms == 0ULL) {
                b->post_enroll_lift_ms = now;
            }
            bool settled = lifted && (now >= b->post_enroll_lift_ms) &&
                           ((now - b->post_enroll_lift_ms) >= (uint64_t)b->post_enroll_settle_ms);
            bool max_expired = (now >= b->post_enroll_done_ms) &&
                               ((now - b->post_enroll_done_ms) >= (uint64_t)b->post_enroll_max_wait_ms);
            if (settled || max_expired) {
                b->pending_post_enroll_cleanup = false;
                do_post_enroll = true;
                post_lifted    = lifted;
                post_wait_ms   = (now >= b->post_enroll_done_ms) ? (now - b->post_enroll_done_ms) : 0ULL;
                if (lifted) {
                    b->hal_ptr_down_sent = false;
                    b->hal_ptr_down_hw_active = false;
                }
            }
        }
    }

    if (b->pending_pin_reset_lockout && b->hal != NULL && b->mfp_aidl_ready != 0u) {
        do_pin_reset  = true;
        pin_reset_uid = b->pending_pin_reset_uid ? b->pending_pin_reset_uid : 100u;
        memcpy(pin_reset_key, b->hmac_key, 32u);
        b->pending_pin_reset_lockout = false;
    }
    if (b->pending_orphan_remove_cnt > 0u && b->hal != NULL && b->mfp_aidl_ready != 0u) {
        orphan_cnt = (b->pending_orphan_remove_cnt > 8u) ? 8u : b->pending_orphan_remove_cnt;
        memcpy(orphan_fids, b->pending_orphan_remove_fids, orphan_cnt * sizeof(uint32_t));
        b->pending_orphan_remove_cnt = 0u;
        memset(b->pending_orphan_remove_fids, 0, sizeof(b->pending_orphan_remove_fids));
    }
    if (b->wd_pending_screen_state && b->hal != NULL && b->mfp_aidl_ready != 0u) {
        do_screen_state = true;
        screen_on_val   = b->wd_pending_screen_on;
        b->wd_pending_screen_state = false;
    }
    if (b->pending_q_cancel_hal) {
        if (pending_q_cancel_is_expired_locked(b)) {
            clear_pending_q_cancel_locked(b);
        } else if (pending_q_cancel_can_flush_locked(b)) {
            if (b->hal != NULL) {
                do_q_cancel     = true;
                do_q_cancel_rev = b->pending_q_cancel_revoke;
                if (b->pending_q_cancel_ptr_up && b->hal_ptr_down_hw_active) {
                    do_q_cancel_up = true;
                    b->hal_ptr_down_hw_active = false;
                }
            }
            if (!b->op.active &&
                (b->pending_q_cancel_op_gen == 0ULL ||
                 b->pending_q_cancel_op_gen >= b->op_gen)) {
                b->hal_ptr_down_sent = false;
            }
            clear_pending_q_cancel_locked(b);
        }
    }
    if (b->pending_q_ptr_up) {
        if (b->hal != NULL && b->hal_ptr_down_hw_active && !do_q_cancel_up) {
            do_q_ptr_up = true;
            b->hal_ptr_down_hw_active = false;
        }
        b->pending_q_ptr_up = false;
    }

    if (b->hal != NULL && (do_cancel || do_revoke || do_disarm || do_rearm_ext ||
                           do_post_enroll || do_pin_reset || orphan_cnt > 0u ||
                           do_screen_state || do_q_cancel || do_q_ptr_up)) {
        hal = b->hal;
        b->hal_users++;
    }
    pthread_mutex_unlock(&b->mu);

    if (!hal) {
        wipe_bytes(pin_reset_key, sizeof(pin_reset_key));
        return;
    }
    if (do_rearm_ext) {
        int rrc = dijun_goodix_hal_rearm_fod_ext(hal);
        bridge_diag_log(b, "auth_hal_idle_rearm rc=%d", rrc);
    }
    if (do_cancel) {
        (void)dijun_goodix_hal_cancel(hal);
    }
    if (do_revoke) {
        int rev_rc = dijun_goodix_hal_revoke_challenge(hal);
        bridge_diag_log(b, "revoke_challenge rc=%d src=cb_cleanup", rev_rc);
    }
    if (do_disarm) {
        int drc = dijun_goodix_hal_disarm_fod_idle(hal, do_disarm_press);
        bridge_diag_log(b, "fod_disarm_idle rc=%d release_press=%d", drc, do_disarm_press ? 1 : 0);
    }
    if (do_post_enroll) {
        uint64_t post_t0 = mono_ms_now();
        int rev_rc = dijun_goodix_hal_revoke_challenge(hal);
        bridge_diag_log(b, "revoke_challenge rc=%d src=post_enroll_settled wait_ms=%llu lifted=%d",
                        rev_rc, (unsigned long long)post_wait_ms, post_lifted ? 1 : 0);
        int drc = dijun_goodix_hal_disarm_fod_idle(hal, post_lifted);
        bridge_diag_log(b, "fod_disarm_idle rc=%d release_press=%d src=post_enroll_settled",
                        drc, post_lifted ? 1 : 0);
        uint64_t post_t1 = mono_ms_now();
        bridge_diag_log(b, "post_enroll_cleanup_done rev_rc=%d disarm_rc=%d lifted=%d wait_ms=%llu elapsed_ms=%llu",
                        rev_rc, drc, post_lifted ? 1 : 0, (unsigned long long)post_wait_ms,
                        (unsigned long long)(post_t1 >= post_t0 ? (post_t1 - post_t0) : 0ULL));
    }
    if (do_pin_reset) {
        int lrc = dijun_goodix_hal_reset_lockout(hal, pin_reset_uid, pin_reset_key);
        if (lrc == 0) {
            pthread_mutex_lock(&b->mu);
            b->hw_lockout_dirty = false;
            pthread_mutex_unlock(&b->mu);
        }
        bridge_diag_log(b, "pin_unlock_hal_reset_lockout uid=%u rc=%d", pin_reset_uid, lrc);
    }
    wipe_bytes(pin_reset_key, sizeof(pin_reset_key));
    if (orphan_cnt > 0u) {
        int rrc = dijun_goodix_hal_remove(hal, orphan_fids, orphan_cnt);
        bridge_diag_log(b, "reconcile_hal_remove_async cnt=%u rc=%d", orphan_cnt, rrc);
    }
    if (do_q_cancel) {
        if (do_q_cancel_up || do_q_ptr_up) {
            (void)dijun_goodix_hal_pointer_up(hal);
            bridge_diag_log(b, "ptr_up reason=%s paired=1",
                            do_q_cancel_up ? "q_cancel_paired" : "q_overflow_paired_before_cancel");
        }
        (void)dijun_goodix_hal_cancel(hal);
        if (do_q_cancel_rev) {
            int rev_rc = dijun_goodix_hal_revoke_challenge(hal);
            bridge_diag_log(b, "revoke_challenge rc=%d src=q_cancel_overflow", rev_rc);
        }
    } else if (do_q_ptr_up) {
        (void)dijun_goodix_hal_pointer_up(hal);
        bridge_diag_log(b, "ptr_up reason=q_overflow_paired paired=1");
    }
    if (do_screen_state) {
        dijun_goodix_hal_notify_screen_state(hal, screen_on_val);
    }
    pthread_mutex_lock(&b->mu);
    if (b->hal_users > 0u) {
        b->hal_users--;
    }
    if (b->hal_users == 0u) {
        pthread_cond_broadcast(&b->hal_drain_cv);
    }
    pthread_mutex_unlock(&b->mu);
}

static void bridge_hal_diag_cb(void *ctx, const char *msg)
{
    const struct dijun_fp_bridge *b = (const struct dijun_fp_bridge *)ctx;
    if (b && msg && msg[0]) {
        bridge_diag_log(b, "%s", msg);
    }
}

static void wd_fail_active_op_locked(struct dijun_fp_bridge *b,
                                     uint64_t op_gen,
                                     const char *reason)
{
    if (!b || b->stop_flag || !b->op.active || b->op_gen != op_gen) {
        return;
    }
    int owner_fd = b->op.owner_fd;
    uint16_t op_kind = b->op.op_kind;
    uint64_t sched_id = b->op.schedule_id;
    uint32_t op_uid = resolve_op_uid_locked(b);
    clear_active_op_locked(b);
    b->op_gen++;
    if (op_kind == DIJUN_FP_OP_ENROLL_START) {
        emit_enroll_reject_locked(b, owner_fd, sched_id, reason);
    } else {
        emit_auth_reject_locked(b, owner_fd, op_kind, sched_id, op_uid, false, reason);
    }
}

static void wd_finish_and_release_hal(struct dijun_fp_bridge *b,
                                      struct dijun_goodix_hal *hal,
                                      uint64_t op_gen,
                                      uint32_t new_retry_cnt,
                                      bool rearm_stage2,
                                      bool hal_op_may_be_active)
{
    bool op_live_in_hal = hal_op_may_be_active;
    pthread_mutex_lock(&b->mu);
    /* P1-17: Atomically drain any CANCEL/disconnect queued between post_valid and dropping
     * wd_recovering (or if the active op already ended) so no HAL auth is left dangling. */
    for (;;) {
        bool need_cancel = false;
        bool need_ptr_up = false;
        bool need_revoke = false;
        bool same_op_now = (!b->stop_flag && b->op.active && b->op_gen == op_gen && b->hal == hal);
        if (b->wd_pending_cancel) {
            need_ptr_up = b->wd_pending_cancel_ptr_up && b->hal_ptr_down_hw_active;
            if (b->wd_pending_cancel_ptr_up) {
                b->hal_ptr_down_hw_active = false;
            }
            need_revoke = b->wd_pending_cancel_revoke;
            need_cancel = op_live_in_hal;
            b->wd_pending_cancel        = false;
            b->wd_pending_cancel_ptr_up = false;
            b->wd_pending_cancel_revoke = false;
            op_live_in_hal = false;
        } else if (op_live_in_hal && !same_op_now) {
            need_cancel = true;
            op_live_in_hal = false;
        } else {
            break;
        }
        pthread_mutex_unlock(&b->mu);
        if (hal != NULL) {
            if (need_ptr_up) {
                (void)dijun_goodix_hal_pointer_up(hal);
            }
            if (need_cancel) {
                (void)dijun_goodix_hal_cancel(hal);
                bridge_diag_log(b, "auth_workmode_recovery flushed_pending_cancel op_gen=%llu",
                                (unsigned long long)op_gen);
            }
            if (need_revoke) {
                (void)dijun_goodix_hal_revoke_challenge(hal);
            }
        }
        pthread_mutex_lock(&b->mu);
    }

    uint64_t now = mono_ms_now();
    bool same_op = (!b->stop_flag && b->op.active && b->op_gen == op_gen);
    if (same_op) {
        b->auth_workmode_retry_cnt = new_retry_cnt;
        if (b->auth_workmode_seen) {
            b->wd_suppress_cancel_err = false;
            b->wd_suppress_until_ms   = 0ULL;
        } else {
            if (b->wd_suppress_cancel_err) {
                b->wd_suppress_until_ms = now + 500ULL;
            }
            if (rearm_stage2 && b->hal != NULL && b->mfp_aidl_ready != 0u) {
                b->auth_workmode_wd_armed       = true;
                b->auth_workmode_started_ms     = now;
                b->auth_workmode_cur_timeout_ms = b->auth_workmode_watchdog_ms;
                b->auth_workmode_press_deferred = false;
                b->auth_press_1022_active       = false;
                b->auth_press_1022_ms           = 0ULL;
            }
        }
    } else {
        b->wd_suppress_cancel_err = false;
        b->wd_suppress_until_ms   = 0ULL;
        b->wd_err5_suppressed     = false;
    }
    b->wd_recovering = false;
    if (b->hal_users > 0u) {
        b->hal_users--;
    }
    if (b->hal_users == 0u) {
        pthread_cond_broadcast(&b->hal_drain_cv);
    }
    wake_bridge_loop_locked(b);
    pthread_mutex_unlock(&b->mu);
}

static bool wd_try_replay_pointer_down(struct dijun_fp_bridge *b,
                                       struct dijun_goodix_hal *hal,
                                       uint64_t op_gen)
{
    bool replay_down = false;
    bool replay_from_lpwg = false;
    int32_t rx = 0, ry = 0;
    uint32_t rmin = 64u, rmaj = 64u;
    pthread_mutex_lock(&b->mu);
    if (!b->stop_flag && b->op.active && b->op_gen == op_gen && b->hal == hal &&
        b->finger_down && !b->hal_ptr_down_sent) {
        /* R2-K1: Re-check finger_down AFTER authenticate() completes so a finger lift
         * during cancel/reset_session/authenticate can never emit a stale orphan pointer_down. */
        replay_down = true;
        replay_from_lpwg = b->last_touch_from_lpwg;
        rx   = b->last_touch_x;
        ry   = b->last_touch_y;
        rmin = b->last_touch_minor ? b->last_touch_minor : 64u;
        rmaj = b->last_touch_major ? b->last_touch_major : 64u;
        b->hal_ptr_down_sent = true;
    }
    pthread_mutex_unlock(&b->mu);
    if (replay_down) {
        int prc = dijun_goodix_hal_pointer_down_ex(hal, rx, ry, rmin, rmaj, replay_from_lpwg);
        pthread_mutex_lock(&b->mu);
        if (prc == 0 && b->hal == hal) {
            b->hal_ptr_down_hw_active = true;
        } else if (prc != 0 && b->op.active && b->op_gen == op_gen) {
            b->hal_ptr_down_sent = false;
        }
        pthread_mutex_unlock(&b->mu);
        if (prc != 0) {
            return false;
        }
    }
    return replay_down;
}

static void *auth_workmode_wd_thread(void *raw)
{
    struct fp_wd_recover_job j = *(const struct fp_wd_recover_job *)raw;
    struct dijun_fp_bridge *b = j.b;
    struct dijun_goodix_hal *hal = j.hal;

    bool run_stage2 = (j.stage >= 2u);
    bool stage1_canceled = false;
    bool hal_op_may_be_active = true;
    if (!run_stage2) {
        bool alive = dijun_goodix_hal_is_alive(hal);
        if (!alive) {
            bridge_diag_log(b, "auth_workmode_watchdog_triggered sched=%llu elapsed_ms=%llu stage=1 alive=0 -> escalate_reset",
                            (unsigned long long)j.sched_id, (unsigned long long)j.elapsed_ms);
            run_stage2 = true;
        } else {
            bridge_diag_log(b, "auth_workmode_watchdog_triggered sched=%llu elapsed_ms=%llu stage=1 -> cancel_reauth",
                            (unsigned long long)j.sched_id, (unsigned long long)j.elapsed_ms);
            int crc = dijun_goodix_hal_cancel(hal);
            stage1_canceled = (crc == 0);
            int reauth_rc = -ECANCELED;
            bool replay_down = false;

            pthread_mutex_lock(&b->mu);
            bool op_still_live = (!b->stop_flag && b->op.active && b->op_gen == j.op_gen &&
                                  b->hal == hal);
            bool late_wm = b->auth_workmode_seen;
            bool suppressed_err5 = b->wd_err5_suppressed;
            /* P1-17: Once cancel() returned 0 (or onError(5) was already suppressed), a late
             * 1021/1/8 belongs to the canceled auth; continue to reauth so auth never hangs. */
            bool still_valid = op_still_live && (!late_wm || crc == 0 || suppressed_err5);
            if (still_valid && late_wm && (crc == 0 || suppressed_err5)) {
                b->auth_workmode_seen = false;
                bridge_diag_log(b, "auth_workmode_recovery sched=%llu stage=1 cleared_stale_late_workmode crc=%d err5_supp=%d",
                                (unsigned long long)j.sched_id, crc, suppressed_err5 ? 1 : 0);
            }
            if (crc == 0 && still_valid) {
                b->hal_ptr_down_sent = false;
            }
            if (!still_valid && op_still_live && late_wm && !suppressed_err5) {
                b->wd_suppress_cancel_err = false;
                b->wd_suppress_until_ms   = 0ULL;
            }
            pthread_mutex_unlock(&b->mu);

            if (!still_valid) {
                bridge_diag_log(b, "auth_workmode_recovery sched=%llu stage=1 cancel_rc=%d aborted=op_changed",
                                (unsigned long long)j.sched_id, crc);
                wd_finish_and_release_hal(b, hal, j.op_gen, 1u, false, !stage1_canceled);
                return NULL;
            }
            if (crc == 0) {
                bool retry_lpwg = false;
                pthread_mutex_lock(&b->mu);
                retry_lpwg = (b->finger_down && b->last_touch_from_lpwg);
                pthread_mutex_unlock(&b->mu);
                reauth_rc = dijun_goodix_hal_authenticate_ex(hal, j.uid, j.chal, retry_lpwg);
                if (reauth_rc == 0) {
                    pthread_mutex_lock(&b->mu);
                    bool post_valid = (!b->stop_flag && b->op.active && b->op_gen == j.op_gen &&
                                       b->hal == hal);
                    pthread_mutex_unlock(&b->mu);
                    if (!post_valid) {
                        bridge_diag_log(b, "auth_workmode_recovery sched=%llu stage=1 reauth_canceled_after_op_change",
                                        (unsigned long long)j.sched_id);
                        wd_finish_and_release_hal(b, hal, j.op_gen, 1u, false, true);
                        return NULL;
                    }
                    replay_down = wd_try_replay_pointer_down(b, hal, j.op_gen);
                    bridge_diag_log(b, "auth_workmode_recovery sched=%llu stage=1 cancel_rc=%d reauth_rc=0 replay=%d",
                                    (unsigned long long)j.sched_id, crc, replay_down ? 1 : 0);
                    wd_finish_and_release_hal(b, hal, j.op_gen, 1u, true, true);
                    return NULL;
                }
            }
            bridge_diag_log(b, "auth_workmode_recovery sched=%llu stage=1 cancel_rc=%d reauth_rc=%d -> escalate_reset",
                            (unsigned long long)j.sched_id, crc, reauth_rc);
            run_stage2 = true;
        }
    }

    if (run_stage2) {
        pthread_mutex_lock(&b->mu);
        bool op_still_live = (!b->stop_flag && b->op.active && b->op_gen == j.op_gen &&
                              b->hal == hal);
        bool late_wm = b->auth_workmode_seen;
        /* P1-1: If stage-1 cancel() already succeeded (and reauth failed), no HAL auth is
         * active; a late 1021/1/8 belongs to the canceled auth and must not abort stage 2. */
        bool still_valid = op_still_live && (!late_wm || b->wd_err5_suppressed || stage1_canceled);
        if (still_valid) {
            if (late_wm && stage1_canceled && !b->wd_err5_suppressed) {
                bridge_diag_log(b, "auth_workmode_recovery sched=%llu stage=2 cleared_stale_late_workmode_after_s1_cancel",
                                (unsigned long long)j.sched_id);
            }
            b->auth_workmode_seen     = false;
            b->wd_suppress_cancel_err = true;
            b->wd_err5_suppressed     = false;
            b->wd_suppress_until_ms   = mono_ms_now() + 2000ULL;
        } else if (op_still_live && late_wm && !b->wd_err5_suppressed && !stage1_canceled) {
            b->wd_suppress_cancel_err = false;
            b->wd_suppress_until_ms   = 0ULL;
        }
        pthread_mutex_unlock(&b->mu);
        if (!still_valid) {
            wd_finish_and_release_hal(b, hal, j.op_gen, 2u, false, !stage1_canceled);
            return NULL;
        }

        bridge_diag_log(b, "auth_workmode_watchdog_triggered sched=%llu elapsed_ms=%llu stage=2 -> reset_session",
                        (unsigned long long)j.sched_id, (unsigned long long)j.elapsed_ms);
        int rrc = dijun_goodix_hal_reset_session(hal);
        int reauth_rc = -ECANCELED;
        bool replay_down = false;
        hal_op_may_be_active = false;

        pthread_mutex_lock(&b->mu);
        still_valid = (!b->stop_flag && b->op.active && b->op_gen == j.op_gen && b->hal == hal);
        if (rrc != 0) {
            b->mfp_aidl_ready         = 0u;
            b->hal_ptr_down_sent      = false;
            b->hal_ptr_down_hw_active = false;
            wd_fail_active_op_locked(b, j.op_gen,
                                     (rrc == -ETIMEDOUT) ? "wd_reset_session_timeout"
                                                         : "wd_reset_session_fail");
        } else {
            if (b->hal == hal) {
                b->hal_ptr_down_hw_active = false;
                b->hal_dispatched_op_gen  = 0ULL;
            }
            if (still_valid) {
                b->hal_ptr_down_sent = false;
                if (j.op_gen > b->hal_dispatched_op_gen) {
                    b->hal_dispatched_op_gen = j.op_gen;
                }
            }
        }
        pthread_mutex_unlock(&b->mu);

        if (rrc == 0 && still_valid) {
            bool retry_lpwg = false;
            pthread_mutex_lock(&b->mu);
            retry_lpwg = (b->finger_down && b->last_touch_from_lpwg);
            pthread_mutex_unlock(&b->mu);
            reauth_rc = dijun_goodix_hal_authenticate_ex(hal, j.uid, j.chal, retry_lpwg);
            if (reauth_rc != 0) {
                pthread_mutex_lock(&b->mu);
                b->mfp_aidl_ready    = 0u;
                b->hal_ptr_down_sent = false;
                wd_fail_active_op_locked(b, j.op_gen, "wd_reauth_fail");
                pthread_mutex_unlock(&b->mu);
            } else {
                hal_op_may_be_active = true;
                pthread_mutex_lock(&b->mu);
                bool post_valid = (!b->stop_flag && b->op.active && b->op_gen == j.op_gen &&
                                   b->hal == hal);
                pthread_mutex_unlock(&b->mu);
                if (post_valid) {
                    replay_down = wd_try_replay_pointer_down(b, hal, j.op_gen);
                }
            }
        }
        bridge_diag_log(b, "auth_workmode_recovery sched=%llu stage=2 reset_rc=%d reauth_rc=%d replay=%d",
                        (unsigned long long)j.sched_id, rrc, reauth_rc, replay_down ? 1 : 0);
    }

    wd_finish_and_release_hal(b, hal, j.op_gen, 2u, false, hal_op_may_be_active);
    return NULL;
}

static void reap_finished_wd_thread_if_idle(struct dijun_fp_bridge *b)
{
    if (!b) return;
    pthread_t th;
    bool do_join = false;
    pthread_mutex_lock(&b->mu);
    if (b->wd_th_exists && !b->wd_recovering) {
        th = b->wd_th;
        b->wd_th_exists = false;
        do_join = true;
    }
    pthread_mutex_unlock(&b->mu);
    if (do_join) {
        (void)pthread_join(th, NULL);
    }
}

static void check_auth_workmode_watchdog(struct dijun_fp_bridge *b)
{
    if (!b) return;
    reap_finished_wd_thread_if_idle(b);

    bool spawn = false;
    pthread_mutex_lock(&b->mu);
    if (b->wd_recovering) {
        pthread_mutex_unlock(&b->mu);
        return;
    }
    if (b->auth_workmode_wd_armed) {
        if (b->stop_flag || !b->op.active || b->op_gen != b->auth_workmode_op_gen ||
            b->auth_workmode_seen || b->hal == NULL || b->mfp_aidl_ready == 0u ||
            b->auth_workmode_retry_cnt >= 2u) {
            b->auth_workmode_wd_armed = false;
        } else {
            uint64_t now = mono_ms_now();
            uint32_t limit_ms = b->auth_workmode_cur_timeout_ms
                                ? b->auth_workmode_cur_timeout_ms
                                : b->auth_workmode_watchdog_ms;
            uint64_t elapsed = (now >= b->auth_workmode_started_ms)
                               ? (now - b->auth_workmode_started_ms)
                               : 0ULL;
            bool ready_to_fire = (elapsed >= (uint64_t)limit_ms);
            if (ready_to_fire) {
                /* R8-r7: Avoid interrupting an active mid-press capture while keeping a strict
                 * upper bound so a wedged sensor or held/repeated finger never starves recovery. */
                bool press_guard = b->auth_press_1022_active ||
                                   (b->finger_down && !b->auth_workmode_wd_explicit);
                if (press_guard) {
                    uint64_t p_start = b->auth_press_1022_active
                                       ? b->auth_press_1022_ms
                                       : b->press_down_ms;
                    uint64_t p_dur = (p_start != 0ULL && now >= p_start) ? (now - p_start) : 0ULL;
                    uint32_t grace_ms = b->auth_workmode_wd_explicit
                                        ? (limit_ms < 500u ? limit_ms : 500u)
                                        : 500u;
                    uint32_t max_ext_ms = b->auth_workmode_wd_explicit
                                          ? (limit_ms < 600u ? limit_ms : 600u)
                                          : 600u;
                    if (p_dur < (uint64_t)grace_ms &&
                        elapsed < (uint64_t)limit_ms + (uint64_t)max_ext_ms) {
                        if (!b->auth_workmode_press_deferred) {
                            b->auth_workmode_press_deferred = true;
                            bridge_diag_log(b, "auth_workmode_watchdog_deferred sched=%llu elapsed_ms=%llu press_ms=%llu src=%s",
                                            (unsigned long long)b->auth_workmode_sched_id,
                                            (unsigned long long)elapsed,
                                            (unsigned long long)p_dur,
                                            b->auth_press_1022_active ? "code1022" : "finger_down");
                        }
                        ready_to_fire = false;
                    }
                }
            }
            if (ready_to_fire) {
                b->auth_workmode_wd_armed = false;
                b->auth_workmode_press_deferred = false;
                b->wd_job.b          = b;
                b->wd_job.hal        = b->hal;
                b->wd_job.op_gen     = b->auth_workmode_op_gen;
                b->wd_job.sched_id   = b->auth_workmode_sched_id;
                b->wd_job.chal       = b->auth_workmode_chal;
                b->wd_job.uid        = b->auth_workmode_uid;
                b->wd_job.elapsed_ms = now - b->auth_workmode_started_ms;
                b->wd_job.stage      = (b->auth_workmode_retry_cnt == 0u) ? 1u : 2u;
                b->wd_recovering            = true;
                b->wd_recovering_op_gen     = b->auth_workmode_op_gen;
                b->wd_suppress_cancel_err   = true;
                b->wd_suppress_until_ms     = now + 2000ULL;
                b->wd_err5_suppressed       = false;
                b->wd_pending_cancel        = false;
                b->wd_pending_cancel_ptr_up = false;
                b->wd_pending_cancel_revoke = false;
                b->hal_users++;
                spawn = true;
            }
        }
    }
    pthread_mutex_unlock(&b->mu);

    if (!spawn) return;

    pthread_t th;
    int prc = pthread_create(&th, NULL, auth_workmode_wd_thread, &b->wd_job);
    if (prc == 0) {
        pthread_mutex_lock(&b->mu);
        b->wd_th        = th;
        b->wd_th_exists = true;
        pthread_mutex_unlock(&b->mu);
    } else {
        pthread_mutex_lock(&b->mu);
        b->wd_recovering          = false;
        b->wd_suppress_cancel_err = false;
        b->wd_suppress_until_ms   = 0ULL;
        if (b->hal_users > 0u) {
            b->hal_users--;
        }
        if (b->hal_users == 0u) {
            pthread_cond_broadcast(&b->hal_drain_cv);
        }
        pthread_mutex_unlock(&b->mu);
        bridge_diag_log(b, "auth_workmode_watchdog_spawn_fail rc=%d", prc);
    }
}

void dijun_fp_init_unicast_nl_addr(uint32_t pid, uint32_t *out_family,
                                   uint32_t *out_pid, uint32_t *out_groups)
{
    if (out_family) *out_family = AF_NETLINK;
    if (out_pid)    *out_pid    = pid;
    /* Verified against mi_fp/fp_netlink.c:42 (dst_group = 0): protocol 29 is strictly unicast.
     * Setting nl_groups = 0u avoids -EPERM when running without CAP_NET_ADMIN. */
    if (out_groups) *out_groups = 0u;
}

bool dijun_fp_should_open_direct_hw_nodes(uint32_t hal_ready_mask,
                                          int32_t mfp_pid,
                                          bool has_test_ops)
{
    if (has_test_ops) {
        return false;
    }
    if ((hal_ready_mask & DIJUN_FP_HW_READY_MFP_AIDL) != 0u) {
        return false;
    }
    if (mfp_pid > 1) {
        return false;
    }
    return true;
}

int dijun_fp_bridge_get_nl_fd_for_test(const struct dijun_fp_bridge *b)
{
    if (!b) return -1;
    pthread_mutex_lock((pthread_mutex_t *)&b->mu);
    int fd = b->nl_fd;
    pthread_mutex_unlock((pthread_mutex_t *)&b->mu);
    return fd;
}

static void probe_hardware_backends_inner(struct dijun_fp_bridge *b, bool is_reprobe)
{
    /* R2 Track 3: On reprobe, close the stale HAL/ISession BEFORE opening a new one so
     * single-session mfp-daemon AIDL V4 / shared Goodix HAL callbacks cannot be torn down
     * by a trailing old_session->close() after createSession() succeeds. */
    if (is_reprobe) {
        pthread_mutex_lock(&b->mu);
        struct dijun_goodix_hal *stale_hal = b->hal;
        b->hal                    = NULL;
        b->hal_gen++;
        b->pending_cb_cancel_hal       = false;
        b->pending_cb_revoke_chal      = false;
        b->pending_post_enroll_cleanup = false;
        clear_pending_q_cancel_locked(b);
        b->pending_q_ptr_up            = false;
        b->hal_ptr_down_hw_active      = false;
        b->hal_dispatched_op_gen       = 0ULL;
        b->auth_workmode_wd_armed      = false;
        b->mfp_aidl_ready              = 0u;
        while (b->hal_users > 0u) {
            pthread_cond_wait(&b->hal_drain_cv, &b->mu);
        }
        bool stopping = b->stop_flag;
        pthread_mutex_unlock(&b->mu);
        if (stale_hal) {
            dijun_goodix_hal_set_diag_cb(stale_hal, NULL, NULL);
            dijun_goodix_hal_close(stale_hal);
        }
        if (stopping) {
            return;
        }
        pthread_mutex_lock(&b->mu);
        stopping = b->stop_flag;
        pthread_mutex_unlock(&b->mu);
        if (stopping) {
            return;
        }
    }

    struct dijun_goodix_hal_cfg hcfg;
    memset(&hcfg, 0, sizeof(hcfg));
    hcfg.goodix_so_path = b->cfg.goodix_so_path;
    hcfg.gf_hal_so_path = b->cfg.gf_hal_so_path;
    hcfg.store_dir      = b->cfg.goodix_store_dir;
    hcfg.test_ops       = b->cfg.test_hal_ops;

    struct dijun_goodix_hal *new_hal = dijun_goodix_hal_open(&hcfg, bridge_on_hal_event, b);
    if (new_hal) {
        dijun_goodix_hal_set_diag_cb(new_hal, bridge_hal_diag_cb, b);
    }
    uint32_t new_mask = dijun_goodix_hal_ready_mask(new_hal);
    int32_t mfp_pid = dijun_goodix_hal_mfp_pid(new_hal);
    bool ifp_online = dijun_goodix_hal_ifp_online(new_hal);
    bool direct_hw = dijun_fp_should_open_direct_hw_nodes(new_mask,
                                                          mfp_pid,
                                                          b->cfg.test_hal_ops != NULL);
#ifndef DIJUN_HOST_TEST_BUILD
    /* R2 Track 3: On OS4.0.5.0 dijun where /vendor/bin/hw/mfp-daemon manages /dev/xiaomi-fp
     * and netlink 29, NEVER open+close /dev/xiaomi-fp or bind netlink 29 before mfp-daemon
     * starts (fp_release() unconditionally calls free_irq() without refcount!). */
    if (direct_hw && !b->cfg.test_hal_ops && access("/vendor/bin/hw/mfp-daemon", X_OK) == 0) {
        const char *allow_hmi = getenv("DIJUN_FP_ALLOW_DIRECT_HMI");
        if (!allow_hmi || allow_hmi[0] != '1' || allow_hmi[1] != '\0') {
            direct_hw = false;
        }
    }
#endif
    const char *nl_mode = "disabled";
    uint32_t dev_ready = 0u;
    pthread_mutex_lock(&b->mu);
    uint8_t fw_byte = b->fw_info_byte;
    int cur_nl = b->nl_fd;
    pthread_mutex_unlock(&b->mu);

    /* When Engine 1 (mfp-daemon AIDL V4) is online OR reprobing, NEVER open+close
     * /dev/xiaomi-fp because mi_fp/fp_driver.c:1051-1057 fp_release() unconditionally
     * calls free_irq() without refcount! */
    if (!b->cfg.test_hal_ops && b->fp_dev_path[0]) {
        if (!direct_hw || is_reprobe) {
            if (access(b->fp_dev_path, R_OK | W_OK) == 0) {
                dev_ready = 1u;
            }
        } else {
            int fd = open(b->fp_dev_path, O_RDWR | O_CLOEXEC | O_NONBLOCK);
            if (fd >= 0) {
                dev_ready = 1u;
                uint8_t fw = 0u;
                if (ioctl(fd, MI_FP_IOC_GET_FW_INFO, &fw) == 0) {
                    fw_byte = fw;
                }
                close(fd);
            }
        }
    }

    uint32_t nl_ready = 0u;
    int opened_nl = -1;
    /* When Engine 1 is online, mfp-daemon/libgf_hal.so owns mi_fp unicast netlink 29 (fp_netlink.c:68);
     * bridge defers closing any earlier offline nl_fd to bridge_event_loop so poll() never races close(). */
    if (!direct_hw) {
        if ((new_mask & DIJUN_FP_HW_READY_MFP_AIDL) != 0u || mfp_pid > 1) {
            nl_ready = 1u;
            nl_mode = "delegated_to_mfp_daemon";
        }
    } else if (cur_nl >= 0) {
        nl_ready = 1u;
        nl_mode = "unicast_bound_g0";
    } else {
        int cand_nl = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, DIJUN_MI_FP_NETLINK_PROTO);
        if (cand_nl >= 0) {
            uint32_t fam = 0u, pid_u32 = 0u, grps = 0u;
            dijun_fp_init_unicast_nl_addr((uint32_t)getpid(), &fam, &pid_u32, &grps);
            struct sockaddr_nl nl_addr;
            memset(&nl_addr, 0, sizeof(nl_addr));
            nl_addr.nl_family = (sa_family_t)fam;
            nl_addr.nl_pid    = pid_u32;
            nl_addr.nl_groups = grps;
            if (bind(cand_nl, (const struct sockaddr *)&nl_addr, sizeof(nl_addr)) == 0) {
                opened_nl = cand_nl;
                nl_ready = 1u;
                nl_mode = "unicast_bound_g0";
            } else {
                close(cand_nl);
                nl_mode = "bind_failed";
            }
        }
    }

    uint32_t sysfs_ready = (b->fingerdown_path[0] && access(b->fingerdown_path, R_OK) == 0) ? 1u : 0u;

    int close_nl_now = -1;
    bool enum_hal = false;
    pthread_mutex_lock(&b->mu);
    if (is_reprobe && b->stop_flag) {
        pthread_mutex_unlock(&b->mu);
        if (opened_nl >= 0) {
            close(opened_nl);
        }
        if (new_hal) {
            dijun_goodix_hal_set_diag_cb(new_hal, NULL, NULL);
            dijun_goodix_hal_close(new_hal);
        }
        return;
    }
    if (!direct_hw) {
        if (b->nl_fd >= 0) {
            int retire_nl = b->nl_fd;
            b->nl_fd = -1;
            if (b->running) {
                b->pending_close_nl_fd = retire_nl;
                wake_bridge_loop_locked(b);
            } else {
                close_nl_now = retire_nl;
            }
        }
    } else if (opened_nl >= 0) {
        if (b->nl_fd < 0 && b->pending_close_nl_fd < 0) {
            b->nl_fd = opened_nl;
            opened_nl = -1;
            if (b->running) {
                wake_bridge_loop_locked(b);
            }
        } else {
            close_nl_now = opened_nl;
            opened_nl = -1;
            nl_ready = (b->nl_fd >= 0) ? 1u : 0u;
        }
    }
    struct dijun_goodix_hal *old_hal = b->hal;
    b->hal                    = new_hal;
    b->hal_gen++;
    b->pending_cb_cancel_hal       = false;
    b->pending_cb_revoke_chal      = false;
    b->pending_post_enroll_cleanup = false;
    clear_pending_q_cancel_locked(b);
    b->pending_q_ptr_up            = false;
    b->hal_ptr_down_hw_active      = false;
    b->hal_dispatched_op_gen       = 0ULL;
    b->auth_workmode_wd_armed      = false;
    b->mfp_aidl_ready              = new_mask;
    b->mi_fp_dev_ready        = dev_ready;
    b->fw_info_byte           = fw_byte;
    b->netlink_ready          = nl_ready;
    b->fingerdown_sysfs_ready = sysfs_ready;
    if (old_hal) {
        while (b->hal_users > 0u) {
            pthread_cond_wait(&b->hal_drain_cv, &b->mu);
        }
    }
    if (new_mask != 0u && b->hal == new_hal && !b->stop_flag) {
        b->hal_users++;
        enum_hal = true;
    }
    pthread_mutex_unlock(&b->mu);

    if (close_nl_now >= 0) {
        close(close_nl_now);
    }
    if (old_hal) {
        dijun_goodix_hal_set_diag_cb(old_hal, NULL, NULL);
        dijun_goodix_hal_close(old_hal);
    }

    if (enum_hal) {
        (void)dijun_goodix_hal_enumerate(new_hal);
        pthread_mutex_lock(&b->mu);
        if (b->hal_users > 0u) {
            b->hal_users--;
        }
        if (b->hal_users == 0u) {
            pthread_cond_broadcast(&b->hal_drain_cv);
        }
        pthread_mutex_unlock(&b->mu);
    }
    if (!is_reprobe || new_mask != 0u) {
        bridge_diag_log(b,
                        "%s ifp_default=%s hal_ready_mask=0x%x mfp_pid=%d mi_fp=%u nl=%u nl_mode=%s sysfs=%u diag=%s",
                        is_reprobe ? "reprobe_online" : "startup",
                        ifp_online ? "online" : "offline",
                        new_mask, (int)mfp_pid,
                        dev_ready, nl_ready, nl_mode,
                        sysfs_ready, dijun_goodix_hal_probe_diag(new_hal));
    }
}

static void handle_dead_hal_locked(struct dijun_fp_bridge *b, const char *reason)
{
    if (!b || b->stop_flag || b->wd_recovering || b->mfp_aidl_ready == 0u) {
        return;
    }
    b->mfp_aidl_ready         = 0u;
    b->hal_ptr_down_sent      = false;
    b->hal_ptr_down_hw_active = false;
    if (b->op.active) {
        int owner_fd = b->op.owner_fd;
        uint16_t op_kind = b->op.op_kind;
        uint64_t sched_id = b->op.schedule_id;
        uint32_t op_uid = resolve_op_uid_locked(b);
        clear_active_op_locked(b);
        b->op_gen++;
        if (op_kind == DIJUN_FP_OP_ENROLL_START) {
            emit_enroll_reject_locked(b, owner_fd, sched_id, reason);
        } else {
            emit_auth_reject_locked(b, owner_fd, op_kind, sched_id, op_uid, false, reason);
        }
    } else {
        bridge_diag_log(b, "mfp_daemon_died_idle -> hal_ready_mask=0");
    }
}

/* Caller MUST hold b->mu and execute on a worker thread (never bridge_event_loop).
 * Pins b->hal via hal_users, drops b->mu during dijun_goodix_hal_is_alive(), and re-acquires b->mu. */
static bool probe_hal_alive_releasing_mu(struct dijun_fp_bridge *b, bool *out_stale_or_stop)
{
    if (out_stale_or_stop) {
        *out_stale_or_stop = false;
    }
    if (!b || b->stop_flag || !b->hal) {
        if (out_stale_or_stop) {
            *out_stale_or_stop = true;
        }
        return false;
    }
    struct dijun_goodix_hal *hal = b->hal;
    uint64_t hgen = b->hal_gen;
    b->hal_users++;
    pthread_mutex_unlock(&b->mu);

    bool alive = dijun_goodix_hal_is_alive(hal);

    pthread_mutex_lock(&b->mu);
    if (b->hal_users > 0u) {
        b->hal_users--;
    }
    if (b->hal_users == 0u) {
        pthread_cond_broadcast(&b->hal_drain_cv);
    }
    if (b->stop_flag || b->hal != hal || b->hal_gen != hgen) {
        if (out_stale_or_stop) {
            *out_stale_or_stop = true;
        }
    }
    return alive;
}

static void reprobe_hardware_backends_if_needed(struct dijun_fp_bridge *b, bool force)
{
    if (!b) return;
    pthread_mutex_lock(&b->mu);
    if (b->wd_recovering || b->stop_flag) {
        pthread_mutex_unlock(&b->mu);
        return;
    }
    if (b->mfp_aidl_ready != 0u && b->hal) {
        if (!dijun_goodix_hal_is_locally_ready(b->hal)) {
            b->mfp_aidl_ready = 0u;
            bridge_diag_log(b, "reprobe_detected_dead_mfp -> clearing_ready_mask");
        } else {
            bool stale = false;
            bool alive = probe_hal_alive_releasing_mu(b, &stale);
            if (stale || b->wd_recovering || b->stop_flag) {
                pthread_mutex_unlock(&b->mu);
                return;
            }
            if (!alive && b->mfp_aidl_ready != 0u) {
                b->mfp_aidl_ready = 0u;
                bridge_diag_log(b, "reprobe_detected_dead_mfp -> clearing_ready_mask");
            }
        }
    }
    if (b->stop_flag || b->mfp_aidl_ready != 0u || b->op.active) {
        pthread_mutex_unlock(&b->mu);
        return;
    }
    uint64_t now = mono_ms_now();
    if (!force && b->last_hw_reprobe_ms != 0ULL &&
        now >= b->last_hw_reprobe_ms &&
        (now - b->last_hw_reprobe_ms) < (uint64_t)b->reprobe_cooldown_ms) {
        pthread_mutex_unlock(&b->mu);
        return;
    }
    b->last_hw_reprobe_ms = now;
    pthread_mutex_unlock(&b->mu);

    probe_hardware_backends_inner(b, true);
}

static void probe_hardware_backends(struct dijun_fp_bridge *b)
{
    pthread_mutex_lock(&b->mu);
    b->last_hw_reprobe_ms = mono_ms_now();
    pthread_mutex_unlock(&b->mu);
    probe_hardware_backends_inner(b, false);
}

static void emit_long_press_wheel_locked(struct dijun_fp_bridge *b, int prefer_fd, uint32_t dur_ms)
{
    if (!b->cfg.enable_long_press_wheel || b->long_press_emitted) {
        return;
    }
    b->long_press_emitted = true;
    b->wheel_trigger_count++;

    struct dijun_fp_async_evt ev;
    memset(&ev, 0, sizeof(ev));
    ev.evt_kind           = DIJUN_FP_EVT_LONG_PRESS;
    ev.result_or_tip_code = DIJUN_FP_TIP_LONG_PRESS_WHEEL;
    ev.schedule_id        = b->op.active ? b->op.schedule_id : 0ULL;
    ev.template_id        = b->last_matched_tid;
    ev.remaining_pct      = dur_ms;
    ev.remain_attempts    = b->remain_attempts;
    ev.oled_hbm_spot      = 0u;

    if (prefer_fd >= 0) {
        (void)send_frame_fd(prefer_fd, DIJUN_MSG_ASYNC_EVT, DIJUN_FP_OP_TOUCH_EVENT, 0u, 0, &ev, sizeof(ev));
    }
    if (b->op.active && b->op.owner_fd >= 0 && b->op.owner_fd != prefer_fd) {
        (void)send_frame_fd(b->op.owner_fd, DIJUN_MSG_ASYNC_EVT, DIJUN_FP_OP_TOUCH_EVENT, 0u, 0, &ev, sizeof(ev));
    }
}

static void check_long_press_timer_locked(struct dijun_fp_bridge *b)
{
    if (!b->finger_down || b->long_press_emitted || b->press_uses_synthetic_ts) {
        return;
    }
    uint64_t now = mono_ms_now();
    if (now >= b->press_down_ms) {
        uint64_t dur = now - b->press_down_ms;
        if (dur >= (uint64_t)b->long_press_threshold_ms) {
            emit_long_press_wheel_locked(b, -1, (uint32_t)dur);
        }
    }
}

/* Execute a single deferred HAL call OUTSIDE b->mu (invoked by hal_worker_loop). */
static void execute_deferred_hal(struct dijun_fp_bridge *b, const struct deferred_hal_call *d)
{
    if (!b || !d || d->act == DEF_HAL_NONE) {
        return;
    }
    pthread_mutex_lock(&b->mu);
    if (b->wd_recovering) {
        /* P0-2: Defense-in-depth guard — defer mutating HAL actions until async recovery ends. */
        if (d->act == DEF_HAL_REMOVE && d->fid_cnt > 0u) {
            queue_orphan_remove_fids_locked(b, d->fids, d->fid_cnt);
        } else if (d->act == DEF_HAL_RESET_LOCKOUT) {
            b->pending_pin_reset_lockout = true;
            b->pending_pin_reset_uid     = d->uid ? d->uid : 100u;
            wake_bridge_loop_locked(b);
        } else if (d->act == DEF_HAL_CANCEL) {
            b->wd_pending_cancel        = true;
            b->wd_pending_cancel_ptr_up |= d->need_ptr_up;
            b->wd_pending_cancel_revoke |= d->need_revoke_chal;
            wake_bridge_loop_locked(b);
        } else if (d->act == DEF_HAL_SCREEN_STATE) {
            b->wd_pending_screen_state = true;
            b->wd_pending_screen_on    = d->screen_on;
            wake_bridge_loop_locked(b);
        }
        pthread_mutex_unlock(&b->mu);
        return;
    }
    if (b->stop_flag) {
        pthread_mutex_unlock(&b->mu);
        return;
    }
    bool do_replay_ptr_down = d->replay_ptr_down;
    bool do_early_1022_restart = d->early_1022_restart;
    bool replay_from_lpwg = d->from_lpwg;
    bool do_auto_reset_lockout = d->auto_reset_lockout;
    if (d->act == DEF_HAL_AUTH || d->act == DEF_HAL_ENROLL) {
        if (!b->op.active || b->op_gen != d->op_gen || b->op.schedule_id != d->sched_id) {
            pthread_mutex_unlock(&b->mu);
            return;
        }
        bool need_probe = d->need_reprobe || (b->mfp_aidl_ready == 0u) ||
                          !b->hal || !dijun_goodix_hal_is_locally_ready(b->hal);
        if (b->mfp_aidl_ready != 0u && b->hal) {
            if (!dijun_goodix_hal_is_locally_ready(b->hal)) {
                b->mfp_aidl_ready = 0u;
                bridge_diag_log(b, "reprobe_detected_dead_mfp -> clearing_ready_mask");
                need_probe = true;
            } else {
                bool stale = false;
                bool alive = probe_hal_alive_releasing_mu(b, &stale);
                if (b->stop_flag || b->wd_recovering ||
                    !b->op.active || b->op_gen != d->op_gen || b->op.schedule_id != d->sched_id) {
                    pthread_mutex_unlock(&b->mu);
                    return;
                }
                if (stale) {
                    int owner_fd = b->op.owner_fd;
                    uint16_t op_kind = b->op.op_kind;
                    b->hal_ptr_down_sent = false;
                    clear_active_op_locked(b);
                    b->op_gen++;
                    if (d->act == DEF_HAL_ENROLL) {
                        emit_enroll_reject_locked(b, owner_fd, d->sched_id, "hal_swapped_stale");
                    } else {
                        emit_auth_reject_locked(b, owner_fd, op_kind, d->sched_id, d->uid, false,
                                                "hal_swapped_stale");
                    }
                    pthread_mutex_unlock(&b->mu);
                    return;
                }
                if (!alive) {
                    b->mfp_aidl_ready = 0u;
                    bridge_diag_log(b, "reprobe_detected_dead_mfp -> clearing_ready_mask");
                    need_probe = true;
                }
            }
        }
        if (need_probe && (b->mfp_aidl_ready == 0u || !b->hal)) {
            b->hal_reprobe_queued = false;
            b->hal_reprobe_force  = false;
            b->last_hw_reprobe_ms = mono_ms_now();
            pthread_mutex_unlock(&b->mu);
            probe_hardware_backends_inner(b, true);
            pthread_mutex_lock(&b->mu);
        }
        if (b->stop_flag || b->wd_recovering ||
            !b->op.active || b->op_gen != d->op_gen || b->op.schedule_id != d->sched_id) {
            pthread_mutex_unlock(&b->mu);
            return;
        }
        if (b->mfp_aidl_ready == 0u || !b->hal) {
            if (d->act == DEF_HAL_ENROLL) {
                int owner_fd = b->op.owner_fd;
                clear_active_op_locked(b);
                b->op_gen++;
                emit_enroll_reject_locked(b, owner_fd, d->sched_id, "no_real_hal_failclosed");
            } else if (!d->need_reprobe) {
                int owner_fd = b->op.owner_fd;
                uint16_t op_kind = b->op.op_kind;
                b->hal_ptr_down_sent = false;
                clear_active_op_locked(b);
                b->op_gen++;
                emit_auth_reject_locked(b, owner_fd, op_kind, d->sched_id, d->uid, false,
                                        "hal_unavailable_no_hal");
            }
            /* When d->need_reprobe was already true on DEF_HAL_AUTH (HAL offline at enqueue),
             * keep op armed silently until Cancel or touch (PIN fallback contract). */
            pthread_mutex_unlock(&b->mu);
            return;
        }
        if (need_probe) {
            if (d->act == DEF_HAL_ENROLL) {
                (void)sync_enroll_active_locked(b, true, true);
                mpay_write_flag(b, "enroll_active", true);
                b->mpay_host_fp_busy = true;
                mpay_write_flag(b, "host_fp_busy", true);
            } else {
                do_auto_reset_lockout = b->hw_lockout_dirty;
                uint64_t now_auth_ms = mono_ms_now();
                if (!b->hal_ptr_down_sent && b->finger_down && now_auth_ms >= b->press_down_ms &&
                    (now_auth_ms - b->press_down_ms) <= 1500ULL) {
                    do_replay_ptr_down   = true;
                    replay_from_lpwg     = b->last_touch_from_lpwg;
                    do_early_1022_restart = consume_early_1022_restart_locked(
                        b, true, replay_from_lpwg, now_auth_ms);
                    b->hal_ptr_down_sent = true;
                }
            }
        }
    }
    struct dijun_goodix_hal *hal = b->hal;
    if (!hal) {
        if ((d->act == DEF_HAL_AUTH || d->act == DEF_HAL_ENROLL) &&
            !b->stop_flag && b->op.active && b->op_gen == d->op_gen &&
            b->op.schedule_id == d->sched_id) {
            int owner_fd = b->op.owner_fd;
            uint16_t op_kind = b->op.op_kind;
            b->hal_ptr_down_sent = false;
            clear_active_op_locked(b);
            b->op_gen++;
            if (d->act == DEF_HAL_ENROLL) {
                emit_enroll_reject_locked(b, owner_fd, d->sched_id, "hal_null");
            } else {
                emit_auth_reject_locked(b, owner_fd, op_kind, d->sched_id, d->uid, false, "hal_null");
            }
        } else if (d->act == DEF_HAL_REMOVE && d->fid_cnt > 0u) {
            queue_orphan_remove_fids_locked(b, d->fids, d->fid_cnt);
        } else if (d->act == DEF_HAL_RESET_LOCKOUT) {
            b->pending_pin_reset_lockout = true;
            b->pending_pin_reset_uid     = d->uid ? d->uid : 100u;
        } else if (d->act == DEF_HAL_PTR_DOWN && b->op.active && b->op_gen == d->op_gen) {
            b->hal_ptr_down_sent = false;
        }
        pthread_mutex_unlock(&b->mu);
        return;
    }
    if (d->act == DEF_HAL_PTR_DOWN) {
        bool stale_down = d->ptr_down_prewarm
            ? (b->op.active || d->op_gen != b->op_gen)
            : (!b->op.active || d->op_gen != b->op_gen);
        if (stale_down) {
            bridge_diag_log(b, "ptr_down reason=skipped_stale_op prewarm=%d dgen=%llu cur=%llu active=%d",
                            d->ptr_down_prewarm ? 1 : 0,
                            (unsigned long long)d->op_gen,
                            (unsigned long long)b->op_gen,
                            b->op.active ? 1 : 0);
            pthread_mutex_unlock(&b->mu);
            return;
        }
    }
    bool flush_prev_cancel = false;
    bool flush_prev_ptr_up = false;
    bool flush_prev_revoke = false;
    if (d->act == DEF_HAL_AUTH || d->act == DEF_HAL_ENROLL) {
        if (b->pending_q_cancel_hal) {
            if (pending_q_cancel_is_expired_locked(b)) {
                clear_pending_q_cancel_locked(b);
            } else if (d->op_gen > b->pending_q_cancel_op_gen) {
                flush_prev_cancel = true;
                flush_prev_revoke = b->pending_q_cancel_revoke;
                if ((b->pending_q_cancel_ptr_up || b->pending_q_ptr_up) &&
                    b->hal_ptr_down_hw_active) {
                    flush_prev_ptr_up = true;
                    b->hal_ptr_down_hw_active = false;
                }
                b->pending_q_ptr_up = false;
                clear_pending_q_cancel_locked(b);
            }
        }
        if (!flush_prev_cancel && d->op_gen > b->hal_dispatched_op_gen) {
            b->hal_dispatched_op_gen = d->op_gen;
        }
    }
    b->hal_users++;
    pthread_mutex_unlock(&b->mu);
    if (flush_prev_cancel) {
        if (flush_prev_ptr_up) {
            (void)dijun_goodix_hal_pointer_up(hal);
            bridge_diag_log(b, "ptr_up reason=pre_op_q_cancel_paired paired=1");
        }
        (void)dijun_goodix_hal_cancel(hal);
        if (flush_prev_revoke) {
            int rev_rc = dijun_goodix_hal_revoke_challenge(hal);
            bridge_diag_log(b, "revoke_challenge rc=%d src=pre_op_q_cancel_flush", rev_rc);
        }
        pthread_mutex_lock(&b->mu);
        bool still_ok = (!b->stop_flag && !b->wd_recovering && b->hal == hal &&
                         b->op.active && b->op_gen == d->op_gen &&
                         b->op.schedule_id == d->sched_id);
        if (still_ok) {
            if (d->op_gen > b->hal_dispatched_op_gen) {
                b->hal_dispatched_op_gen = d->op_gen;
            }
            pthread_mutex_unlock(&b->mu);
        } else {
            if (b->hal_users > 0u) {
                b->hal_users--;
            }
            if (b->hal_users == 0u) {
                pthread_cond_broadcast(&b->hal_drain_cv);
            }
            pthread_mutex_unlock(&b->mu);
            return;
        }
    }
    switch (d->act) {
    case DEF_HAL_ENROLL: {
        int hrc = dijun_goodix_hal_enroll(hal, d->uid, d->chal_or_op, d->key);
        if (hrc != 0) {
            char ed[224];
            ed[0] = '\0';
            (void)dijun_goodix_hal_copy_enroll_diag(hal, ed, sizeof(ed));
            pthread_mutex_lock(&b->mu);
            bridge_diag_log(b, "hal_enroll_failed sched=%llu uid=%u hrc=%d detail=%s",
                            (unsigned long long)d->sched_id, d->uid, hrc,
                            ed[0] ? ed : "none");
            if (hrc == -EIO || hrc == -ETIMEDOUT || hrc == -ENODEV || hrc == -EPIPE) {
                /* Force fresh ISession reprobe on next attempt when Binder/TA timed out or died. */
                b->mfp_aidl_ready = 0u;
                wake_bridge_loop_locked(b);
            }
            if (!b->stop_flag && b->op.active && b->op_gen == d->op_gen &&
                b->op.schedule_id == d->sched_id) {
                int owner_fd = b->op.owner_fd;
                uint64_t rej_sched = b->op.schedule_id;
                clear_active_op_locked(b);
                b->op_gen++;
                emit_enroll_reject_locked(b, owner_fd, rej_sched, "hal_enroll_err");
            }
            pthread_mutex_unlock(&b->mu);
        }
        break;
    }
    case DEF_HAL_AUTH: {
        if (d->pre_revoke_chal) {
            int rev_rc = dijun_goodix_hal_revoke_challenge(hal);
            bridge_diag_log(b, "revoke_challenge rc=%d src=pre_auth_flush", rev_rc);
        }
        /* FP-BUG-02: When 30s timed lockout has expired locally, clear hardware TA lockout via resetLockout(hat) */
        if (do_auto_reset_lockout) {
            int lrc = dijun_goodix_hal_reset_lockout(hal, d->uid, d->key);
            if (lrc == 0) {
                pthread_mutex_lock(&b->mu);
                b->hw_lockout_dirty = false;
                pthread_mutex_unlock(&b->mu);
            } else {
                bridge_diag_log(b, "auto_reset_lockout_deferred uid=%u rc=%d", d->uid, lrc);
            }
        }
        bool auth_from_lpwg = false;
        pthread_mutex_lock(&b->mu);
        auth_from_lpwg = d->from_lpwg || (b->finger_down && b->last_touch_from_lpwg);
        pthread_mutex_unlock(&b->mu);
        int hrc = dijun_goodix_hal_authenticate_ex(hal, d->uid, d->chal_or_op, auth_from_lpwg);
        char ad[224];
        ad[0] = '\0';
        (void)dijun_goodix_hal_copy_auth_diag(hal, ad, sizeof(ad));
        if (hrc != 0) {
            pthread_mutex_lock(&b->mu);
            bridge_diag_log(b, "isession_auth sched=%llu uid=%u hrc=%d %s",
                            (unsigned long long)d->sched_id, d->uid, hrc,
                            ad[0] ? ad : "detail=none");
            if (hrc == -EIO || hrc == -ETIMEDOUT || hrc == -ENODEV || hrc == -EPIPE) {
                /* R3.1-E1 Fix 3: align with DEF_HAL_ENROLL -> force fresh ISession reprobe on next attempt. */
                b->mfp_aidl_ready = 0u;
                wake_bridge_loop_locked(b);
            }
            if (do_replay_ptr_down && b->op.active && b->op_gen == d->op_gen) {
                b->hal_ptr_down_sent = false;
            }
            if (!b->stop_flag && b->op.active && b->op_gen == d->op_gen &&
                b->op.schedule_id == d->sched_id) {
                int owner_fd = b->op.owner_fd;
                uint16_t op_kind = b->op.op_kind;
                uint64_t sched_id = b->op.schedule_id;
                clear_active_op_locked(b);
                b->op_gen++;
                emit_auth_reject_locked(b, owner_fd, op_kind, sched_id, d->uid, false, "hal_auth_err");
            }
            pthread_mutex_unlock(&b->mu);
        } else {
            bridge_diag_log(b, "isession_auth sched=%llu uid=%u hrc=0 %s",
                            (unsigned long long)d->sched_id, d->uid,
                            ad[0] ? ad : "detail=ok");
            pthread_mutex_lock(&b->mu);
            bool enable_wd = ((b->mfp_aidl_ready & DIJUN_FP_HW_READY_MFP_AIDL) != 0u) &&
                             (!b->cfg.test_hal_ops ||
                              b->cfg.test_hal_ops->reset_session != NULL ||
                              b->cfg.auth_workmode_watchdog_ms > 0u);
            if (enable_wd && !b->stop_flag && b->op.active && b->op_gen == d->op_gen && !b->auth_workmode_seen) {
                uint32_t eff_wd_ms = b->auth_workmode_watchdog_ms;
                if (b->post_enroll_first_auth) {
                    b->post_enroll_first_auth = false;
                    if (!b->auth_workmode_wd_explicit && eff_wd_ms < 1000u) {
                        eff_wd_ms = 1000u;
                    }
                }
                b->auth_workmode_wd_armed       = true;
                b->auth_workmode_started_ms     = mono_ms_now();
                b->auth_workmode_op_gen         = d->op_gen;
                b->auth_workmode_sched_id       = d->sched_id;
                b->auth_workmode_chal           = d->chal_or_op;
                b->auth_workmode_uid            = d->uid;
                b->auth_workmode_retry_cnt      = 0u;
                b->auth_workmode_cur_timeout_ms = eff_wd_ms;
                b->auth_workmode_press_deferred = false;
                b->auth_press_1022_active       = false;
                b->auth_press_1022_ms           = 0ULL;
            }
            pthread_mutex_unlock(&b->mu);
            if (do_replay_ptr_down) {
                /* R3.3-A + R2-K1: Re-check finger_down & op_gen AFTER authenticate() finishes
                 * so a finger lift during Binder authenticate() never emits an orphan pointer_down! */
                bool do_replay = false;
                bool do_restart = false;
                pthread_mutex_lock(&b->mu);
                if (!b->stop_flag && b->op.active && b->op_gen == d->op_gen &&
                    b->hal == hal && b->finger_down) {
                    do_replay = true;
                    replay_from_lpwg = b->last_touch_from_lpwg;
                    /* Only force restart if no fresh 1021/1/8 arrived during authenticate(). */
                    do_restart = do_early_1022_restart && !b->auth_workmode_seen;
                } else if (b->op.active && b->op_gen == d->op_gen) {
                    b->hal_ptr_down_sent = false;
                }
                pthread_mutex_unlock(&b->mu);
                if (do_replay) {
                    /* FP-BUG-03 / b000041 P2-1: Screen-off blind press arrived shortly before SceneBoard
                     * scheduled Authenticate; replay onPointerDown and restart stale pre-auth 1022 capture
                     * so a single press unlocks seamlessly without lifting. */
                    int prc = dijun_goodix_hal_pointer_down_restart(
                        hal, d->px, d->py, d->minor, d->major, replay_from_lpwg, do_restart);
                    char pd[192];
                    pd[0] = '\0';
                    (void)dijun_goodix_hal_copy_ptr_diag(hal, pd, sizeof(pd));
                    pthread_mutex_lock(&b->mu);
                    if (prc == 0 && b->hal == hal) {
                        b->hal_ptr_down_hw_active = true;
                    } else if (prc != 0 && b->op.active && b->op_gen == d->op_gen) {
                        b->hal_ptr_down_sent = false;
                    }
                    int scr_on = b->screen_state ? 1 : 0;
                    bridge_diag_log(b, "ptr_down scr_on=%d lpwg=%d replay=1 early1022_restart=%d rc=%d %s",
                                    scr_on, replay_from_lpwg ? 1 : 0, do_restart ? 1 : 0,
                                    prc, pd[0] ? pd : "active_op=1");
                    pthread_mutex_unlock(&b->mu);
                }
            }
        }
        break;
    }
    case DEF_HAL_CANCEL: {
        if (d->need_ptr_up) {
            bool hw_up = false;
            pthread_mutex_lock(&b->mu);
            hw_up = b->hal_ptr_down_hw_active;
            b->hal_ptr_down_hw_active = false;
            pthread_mutex_unlock(&b->mu);
            if (hw_up) {
                (void)dijun_goodix_hal_pointer_up(hal);
                char pd[192];
                pd[0] = '\0';
                (void)dijun_goodix_hal_copy_ptr_diag(hal, pd, sizeof(pd));
                bridge_diag_log(b, "ptr_up reason=cancel_paired %s", pd[0] ? pd : "paired=1");
            } else {
                bridge_diag_log(b, "ptr_up reason=cancel_skipped_no_active_hw_down");
            }
        }
        (void)dijun_goodix_hal_cancel(hal);
        if (d->need_revoke_chal) {
            int rev_rc = dijun_goodix_hal_revoke_challenge(hal);
            bridge_diag_log(b, "revoke_challenge rc=%d src=cancel", rev_rc);
        }
        break;
    }
    case DEF_HAL_REMOVE:
        (void)dijun_goodix_hal_remove(hal, d->fids, d->fid_cnt);
        break;
    case DEF_HAL_RESET_LOCKOUT: {
        int lrc = dijun_goodix_hal_reset_lockout(hal, d->uid, d->key);
        if (lrc == 0) {
            pthread_mutex_lock(&b->mu);
            b->hw_lockout_dirty = false;
            pthread_mutex_unlock(&b->mu);
        } else {
            bridge_diag_log(b, "hal_reset_lockout_deferred uid=%u rc=%d", d->uid, lrc);
        }
        break;
    }
    case DEF_HAL_PTR_DOWN: {
        int prc = dijun_goodix_hal_pointer_down_ex(hal, d->px, d->py, d->minor, d->major, d->from_lpwg);
        int fprc = dijun_goodix_hal_last_fod_press_rc(hal);
        char pd[192];
        pd[0] = '\0';
        (void)dijun_goodix_hal_copy_ptr_diag(hal, pd, sizeof(pd));
        pthread_mutex_lock(&b->mu);
        if (prc == 0 && b->hal == hal) {
            b->hal_ptr_down_hw_active = true;
        } else if (prc != 0 && b->op.active && b->op_gen == d->op_gen) {
            b->hal_ptr_down_sent = false;
        }
        bridge_diag_log(b, "ptr_down scr_on=%d lpwg=%d %s",
                        b->screen_state ? 1 : 0, d->from_lpwg ? 1 : 0, pd[0] ? pd : "detail=none");
        if (fprc != 0) {
            bridge_diag_log(b, "hal_fod_press_err down=1 rc=%d xy=(%d,%d)", fprc, d->px, d->py);
        }
        pthread_mutex_unlock(&b->mu);
        break;
    }
    case DEF_HAL_PTR_UP: {
        bool hw_up = false;
        pthread_mutex_lock(&b->mu);
        hw_up = b->hal_ptr_down_hw_active;
        b->hal_ptr_down_hw_active = false;
        pthread_mutex_unlock(&b->mu);
        if (!hw_up) {
            bridge_diag_log(b, "ptr_up reason=skipped_no_active_hw_down");
            break;
        }
        (void)dijun_goodix_hal_pointer_up(hal);
        int fprc = dijun_goodix_hal_last_fod_press_rc(hal);
        char pd[192];
        pd[0] = '\0';
        (void)dijun_goodix_hal_copy_ptr_diag(hal, pd, sizeof(pd));
        pthread_mutex_lock(&b->mu);
        bridge_diag_log(b, "ptr_up scr_on=%d %s",
                        b->screen_state ? 1 : 0, pd[0] ? pd : "detail=none");
        if (fprc != 0) {
            bridge_diag_log(b, "hal_fod_press_err down=0 rc=%d", fprc);
        }
        pthread_mutex_unlock(&b->mu);
        break;
    }
    case DEF_HAL_SCREEN_STATE:
        dijun_goodix_hal_notify_screen_state(hal, d->screen_on);
        break;
    default:
        break;
    }
    pthread_mutex_lock(&b->mu);
    if (b->hal_users > 0u) {
        b->hal_users--;
    }
    if (b->hal_users == 0u) {
        pthread_cond_broadcast(&b->hal_drain_cv);
    }
    pthread_mutex_unlock(&b->mu);
}

static bool hal_has_pending_cleanup_locked(const struct dijun_fp_bridge *b)
{
    if (!b || b->wd_recovering) {
        return false;
    }
    return b->pending_cb_cancel_hal || b->pending_cb_revoke_chal ||
           b->pending_cb_disarm_fod || b->pending_cb_rearm_fod_ext ||
           b->pending_post_enroll_cleanup || b->pending_pin_reset_lockout ||
           b->pending_orphan_remove_cnt > 0u || b->wd_pending_screen_state ||
           pending_q_cancel_can_flush_locked(b) ||
           pending_q_cancel_is_expired_locked(b) || b->pending_q_ptr_up;
}

static void enqueue_hal_cleanup(struct dijun_fp_bridge *b)
{
    if (!b) return;
    pthread_mutex_lock(&b->mu);
    if (!b->stop_flag && b->hal_work_running && hal_has_pending_cleanup_locked(b) &&
        !b->hal_cleanup_queued) {
        b->hal_cleanup_queued = true;
        pthread_cond_signal(&b->hal_work_cv);
    }
    pthread_mutex_unlock(&b->mu);
}

static void enqueue_hal_reprobe(struct dijun_fp_bridge *b, bool force)
{
    if (!b) return;
    pthread_mutex_lock(&b->mu);
    if (b->stop_flag || !b->hal_work_running || b->wd_recovering || b->op.active) {
        pthread_mutex_unlock(&b->mu);
        return;
    }
    bool need_probe = (b->mfp_aidl_ready == 0u) ||
                      (b->hal && !dijun_goodix_hal_is_locally_ready(b->hal));
    if (!need_probe) {
        if (force && b->hal && !b->hal_alive_check_queued) {
            b->hal_alive_check_queued = true;
            b->last_hal_alive_check_ms = mono_ms_now();
            pthread_cond_signal(&b->hal_work_cv);
        }
        pthread_mutex_unlock(&b->mu);
        return;
    }
    if (!force && b->mfp_aidl_ready == 0u && b->last_hw_reprobe_ms != 0ULL) {
        uint64_t now = mono_ms_now();
        if (now >= b->last_hw_reprobe_ms &&
            (now - b->last_hw_reprobe_ms) < (uint64_t)b->reprobe_cooldown_ms) {
            pthread_mutex_unlock(&b->mu);
            return;
        }
    }
    bool was_q = b->hal_reprobe_queued;
    bool was_f = b->hal_reprobe_force;
    b->hal_reprobe_queued = true;
    b->hal_reprobe_force  = was_f || force;
    if (!was_q || (force && !was_f)) {
        pthread_cond_signal(&b->hal_work_cv);
    }
    pthread_mutex_unlock(&b->mu);
}

static bool hal_act_is_droppable(enum deferred_hal_action act)
{
    return act == DEF_HAL_SCREEN_STATE;
}

static void hal_q_remove_at_locked(struct dijun_fp_bridge *b, uint32_t drop_off)
{
    if (!b || drop_off >= b->hal_q_count) {
        return;
    }
    uint32_t drop_idx = (b->hal_q_head + drop_off) % DIJUN_FP_HAL_Q_CAP;
    wipe_bytes(&b->hal_q[drop_idx], sizeof(b->hal_q[drop_idx]));
    for (uint32_t i = drop_off; i + 1u < b->hal_q_count; ++i) {
        uint32_t dst = (b->hal_q_head + i) % DIJUN_FP_HAL_Q_CAP;
        uint32_t src = (b->hal_q_head + i + 1u) % DIJUN_FP_HAL_Q_CAP;
        b->hal_q[dst] = b->hal_q[src];
    }
    uint32_t last = (b->hal_q_head + b->hal_q_count - 1u) % DIJUN_FP_HAL_Q_CAP;
    wipe_bytes(&b->hal_q[last], sizeof(b->hal_q[last]));
    b->hal_q_count--;
}

static void enqueue_hal_call(struct dijun_fp_bridge *b, const struct deferred_hal_call *d)
{
    if (!b || !d || d->act == DEF_HAL_NONE) {
        return;
    }
    pthread_mutex_lock(&b->mu);
    if (b->stop_flag) {
        pthread_mutex_unlock(&b->mu);
        return;
    }
    if (!b->hal_work_running) {
        pthread_mutex_unlock(&b->mu);
        execute_deferred_hal(b, d);
        return;
    }
    if (d->act == DEF_HAL_SCREEN_STATE) {
        for (uint32_t i = b->hal_q_count; i > 0u; --i) {
            uint32_t idx = (b->hal_q_head + i - 1u) % DIJUN_FP_HAL_Q_CAP;
            if (b->hal_q[idx].act == DEF_HAL_SCREEN_STATE) {
                b->hal_q[idx].screen_on = d->screen_on;
                pthread_cond_signal(&b->hal_work_cv);
                pthread_mutex_unlock(&b->mu);
                return;
            }
        }
    }
    if (d->act == DEF_HAL_CANCEL) {
        uint32_t pi = 0u;
        while (pi < b->hal_q_count) {
            uint32_t pidx = (b->hal_q_head + pi) % DIJUN_FP_HAL_Q_CAP;
            const struct deferred_hal_call *pit = &b->hal_q[pidx];
            if (pit->act == DEF_HAL_PTR_DOWN &&
                ((d->op_gen != 0ULL && pit->op_gen <= d->op_gen) ||
                 (!pit->ptr_down_prewarm && pit->op_gen != b->op_gen))) {
                hal_q_remove_at_locked(b, pi);
                bridge_diag_log(b, "hal_work_q_drop act=ptr_down reason=cancel_purge");
            } else {
                ++pi;
            }
        }
    }
    if (b->hal_q_count >= DIJUN_FP_HAL_Q_CAP) {
        bool found = false;
        uint32_t drop_off = 0u;
        for (uint32_t i = 0u; i < b->hal_q_count; ++i) {
            uint32_t idx = (b->hal_q_head + i) % DIJUN_FP_HAL_Q_CAP;
            if (hal_act_is_droppable(b->hal_q[idx].act)) {
                found = true;
                drop_off = i;
                break;
            }
        }
        if (found) {
            uint32_t drop_idx = (b->hal_q_head + drop_off) % DIJUN_FP_HAL_Q_CAP;
            enum deferred_hal_action dropped_act = b->hal_q[drop_idx].act;
            bool saved_screen_on = b->hal_q[drop_idx].screen_on;
            hal_q_remove_at_locked(b, drop_off);
            if (dropped_act == DEF_HAL_SCREEN_STATE) {
                b->wd_pending_screen_state = true;
                b->wd_pending_screen_on    = saved_screen_on;
                b->hal_cleanup_queued      = true;
            }
            bridge_diag_log(b, "hal_work_q_drop act=%d reason=evict_droppable", (int)dropped_act);
        } else if (hal_act_is_droppable(d->act)) {
            b->wd_pending_screen_state = true;
            b->wd_pending_screen_on    = d->screen_on;
            b->hal_cleanup_queued      = true;
            pthread_cond_signal(&b->hal_work_cv);
            bridge_diag_log(b, "hal_work_q_drop act=%d reason=drop_new_to_pending", (int)d->act);
            pthread_mutex_unlock(&b->mu);
            return;
        } else {
            /* Reclaim stale DEF_HAL_AUTH / DEF_HAL_ENROLL entries whose op is already superseded. */
            uint32_t i = 0u;
            while (i < b->hal_q_count) {
                uint32_t idx = (b->hal_q_head + i) % DIJUN_FP_HAL_Q_CAP;
                const struct deferred_hal_call *it = &b->hal_q[idx];
                if ((it->act == DEF_HAL_AUTH || it->act == DEF_HAL_ENROLL) &&
                    (!b->op.active || it->op_gen != b->op_gen || it->sched_id != b->op.schedule_id)) {
                    enum deferred_hal_action sact = it->act;
                    hal_q_remove_at_locked(b, i);
                    bridge_diag_log(b, "hal_work_q_drop act=%d reason=stale_op_reclaim", (int)sact);
                } else {
                    ++i;
                }
            }
            /* If still full, reclaim one stale paired (PTR_DOWN, PTR_UP) from a superseded op_gen. */
            if (b->hal_q_count >= DIJUN_FP_HAL_Q_CAP) {
                for (uint32_t di = 0u; di < b->hal_q_count; ++di) {
                    uint32_t didx = (b->hal_q_head + di) % DIJUN_FP_HAL_Q_CAP;
                    if (b->hal_q[didx].act == DEF_HAL_PTR_DOWN &&
                        b->hal_q[didx].op_gen != b->op_gen) {
                        uint64_t g = b->hal_q[didx].op_gen;
                        bool pair_found = false;
                        uint32_t ui = 0u;
                        for (uint32_t k = di + 1u; k < b->hal_q_count; ++k) {
                            uint32_t kidx = (b->hal_q_head + k) % DIJUN_FP_HAL_Q_CAP;
                            if (b->hal_q[kidx].act == DEF_HAL_PTR_UP && b->hal_q[kidx].op_gen == g) {
                                pair_found = true;
                                ui = k;
                                break;
                            }
                            if (b->hal_q[kidx].act == DEF_HAL_PTR_DOWN && b->hal_q[kidx].op_gen == g) {
                                break;
                            }
                        }
                        if (pair_found) {
                            hal_q_remove_at_locked(b, ui);
                            hal_q_remove_at_locked(b, di);
                            bridge_diag_log(b, "hal_work_q_drop act=ptr_pair reason=stale_pair_reclaim");
                            break;
                        }
                    }
                }
            }
        }
    }
    if (b->hal_q_count >= DIJUN_FP_HAL_Q_CAP) {
        switch (d->act) {
        case DEF_HAL_REMOVE:
            queue_orphan_remove_fids_locked(b, d->fids, d->fid_cnt);
            b->hal_cleanup_queued = true;
            pthread_cond_signal(&b->hal_work_cv);
            bridge_diag_log(b, "hal_work_q_overflow act=remove routed=pending_orphan cnt=%u", d->fid_cnt);
            break;
        case DEF_HAL_RESET_LOCKOUT:
            b->pending_pin_reset_lockout = true;
            b->pending_pin_reset_uid     = d->uid ? d->uid : 100u;
            b->hal_cleanup_queued        = true;
            pthread_cond_signal(&b->hal_work_cv);
            bridge_diag_log(b, "hal_work_q_overflow act=reset_lockout routed=pending_pin_reset");
            break;
        case DEF_HAL_CANCEL:
            if (pending_q_cancel_is_expired_locked(b)) {
                clear_pending_q_cancel_locked(b);
            }
            if (!b->pending_q_cancel_hal || b->pending_q_cancel_hal_gen != b->hal_gen) {
                b->pending_q_cancel_ptr_up = d->need_ptr_up;
                b->pending_q_cancel_revoke = d->need_revoke_chal;
                b->pending_q_cancel_op_gen = d->op_gen;
            } else {
                b->pending_q_cancel_ptr_up |= d->need_ptr_up;
                b->pending_q_cancel_revoke |= d->need_revoke_chal;
                if (d->op_gen > b->pending_q_cancel_op_gen) {
                    b->pending_q_cancel_op_gen = d->op_gen;
                }
            }
            b->pending_q_cancel_hal     = true;
            b->pending_q_cancel_hal_gen = b->hal_gen;
            if (pending_q_cancel_is_expired_locked(b)) {
                clear_pending_q_cancel_locked(b);
                bridge_diag_log(b, "hal_work_q_overflow act=cancel reason=expired_drop");
                break;
            }
            if (pending_q_cancel_can_flush_locked(b)) {
                b->hal_cleanup_queued = true;
            }
            pthread_cond_signal(&b->hal_work_cv);
            bridge_diag_log(b, "hal_work_q_overflow act=cancel routed=pending_q_cancel op_gen=%llu",
                            (unsigned long long)b->pending_q_cancel_op_gen);
            break;
        case DEF_HAL_ENROLL:
        case DEF_HAL_AUTH:
            if (!b->stop_flag && b->op.active && b->op_gen == d->op_gen &&
                b->op.schedule_id == d->sched_id) {
                int owner_fd = b->op.owner_fd;
                uint16_t op_kind = b->op.op_kind;
                uint64_t sched_id = b->op.schedule_id;
                b->hal_ptr_down_sent = false;
                clear_active_op_locked(b);
                b->op_gen++;
                if (d->act == DEF_HAL_ENROLL) {
                    emit_enroll_reject_locked(b, owner_fd, sched_id, "hal_q_full");
                } else {
                    emit_auth_reject_locked(b, owner_fd, op_kind, sched_id, d->uid, false, "hal_q_full");
                }
            }
            bridge_diag_log(b, "hal_work_q_overflow act=%d reason=hal_q_full", (int)d->act);
            break;
        case DEF_HAL_PTR_DOWN:
            b->hal_ptr_down_sent = false;
            bridge_diag_log(b, "hal_work_q_overflow act=ptr_down reason=drop_new_sync_sent");
            break;
        case DEF_HAL_PTR_UP: {
            bool canceled_queued_down = false;
            for (uint32_t i = b->hal_q_count; i > 0u; --i) {
                uint32_t off = i - 1u;
                uint32_t idx = (b->hal_q_head + off) % DIJUN_FP_HAL_Q_CAP;
                const struct deferred_hal_call *it = &b->hal_q[idx];
                if (it->act == DEF_HAL_PTR_UP || it->act == DEF_HAL_CANCEL ||
                    it->act == DEF_HAL_AUTH || it->act == DEF_HAL_ENROLL) {
                    break;
                }
                if (it->act == DEF_HAL_PTR_DOWN) {
                    if (it->op_gen == d->op_gen) {
                        hal_q_remove_at_locked(b, off);
                        canceled_queued_down = true;
                    }
                    break;
                }
            }
            b->hal_ptr_down_sent = false;
            if (!canceled_queued_down) {
                b->pending_q_ptr_up   = true;
                b->hal_cleanup_queued = true;
                pthread_cond_signal(&b->hal_work_cv);
            }
            bridge_diag_log(b, "hal_work_q_overflow act=ptr_up paired_cancel=%d",
                            canceled_queued_down ? 1 : 0);
            break;
        }
        default:
            break;
        }
        pthread_mutex_unlock(&b->mu);
        return;
    }
    uint32_t tail = (b->hal_q_head + b->hal_q_count) % DIJUN_FP_HAL_Q_CAP;
    b->hal_q[tail] = *d;
    b->hal_q_count++;
    pthread_cond_signal(&b->hal_work_cv);
    pthread_mutex_unlock(&b->mu);
}

static void *hal_worker_loop(void *raw)
{
    struct dijun_fp_bridge *b = (struct dijun_fp_bridge *)raw;
    for (;;) {
        pthread_mutex_lock(&b->mu);
        while (!b->stop_flag && !b->hal_cleanup_queued &&
               !b->mpay_host_unlocked_dirty && !b->state_save_dirty &&
               b->hal_q_count == 0u && !b->hal_reprobe_queued &&
               !b->hal_alive_check_queued) {
            pthread_cond_wait(&b->hal_work_cv, &b->mu);
        }
        if (b->stop_flag) {
            wipe_bytes(b->hal_q, sizeof(b->hal_q));
            b->hal_q_head = 0u;
            b->hal_q_count = 0u;
            b->hal_cleanup_queued = false;
            b->hal_reprobe_queued = false;
            b->hal_reprobe_force = false;
            b->hal_alive_check_queued = false;
            pthread_mutex_unlock(&b->mu);
            break;
        }
        if (b->mpay_host_unlocked_dirty) {
            b->mpay_host_unlocked_dirty = false;
            uint64_t mgen = __atomic_load_n(&b->mpay_unlocked_published_gen, __ATOMIC_RELAXED);
            bool do_mpay_io = (b->mpay_state_dir[0] != '\0' &&
                               !(mgen > 0ULL && b->mpay_unlocked_persisted_gen == mgen));
            bool mval = b->mpay_host_unlocked;
            char mdir[192];
            mdir[0] = '\0';
            if (do_mpay_io) {
                snprintf(mdir, sizeof(mdir), "%s", b->mpay_state_dir);
            }
            pthread_mutex_unlock(&b->mu);
            if (do_mpay_io) {
                bool ok = false;
                pthread_mutex_lock(&b->mpay_io_mu);
                if (__atomic_load_n(&b->mpay_unlocked_published_gen, __ATOMIC_ACQUIRE) == mgen) {
                    ok = mpay_write_state_text_dir(mdir, &b->mpay_tmp_seq, "host_unlocked",
                                                   mval ? "1\n" : "0\n");
                }
                pthread_mutex_unlock(&b->mpay_io_mu);
                if (ok) {
                    pthread_mutex_lock(&b->mu);
                    if (__atomic_load_n(&b->mpay_unlocked_published_gen, __ATOMIC_RELAXED) == mgen) {
                        b->mpay_unlocked_persisted_gen = mgen;
                    }
                    pthread_mutex_unlock(&b->mu);
                }
            }
            continue;
        }
        if (b->hal_cleanup_queued) {
            b->hal_cleanup_queued = false;
            pthread_mutex_unlock(&b->mu);
            uint64_t t0 = mono_ms_now();
            drain_pending_cb_hal_cleanup(b);
            uint64_t t1 = mono_ms_now();
            if (t1 >= t0 && (t1 - t0) >= 200ULL) {
                bridge_diag_log(b, "hal_work_slow kind=cleanup ms=%llu", (unsigned long long)(t1 - t0));
            }
            continue;
        }
        if (b->hal_q_count > 0u) {
            struct deferred_hal_call item = b->hal_q[b->hal_q_head];
            wipe_bytes(&b->hal_q[b->hal_q_head], sizeof(b->hal_q[b->hal_q_head]));
            b->hal_q_head = (b->hal_q_head + 1u) % DIJUN_FP_HAL_Q_CAP;
            b->hal_q_count--;
            pthread_mutex_unlock(&b->mu);
            uint64_t t0 = mono_ms_now();
            execute_deferred_hal(b, &item);
            uint64_t t1 = mono_ms_now();
            if (t1 >= t0 && (t1 - t0) >= 200ULL) {
                bridge_diag_log(b, "hal_work_slow kind=def act=%d ms=%llu",
                                (int)item.act, (unsigned long long)(t1 - t0));
            }
            wipe_bytes(&item, sizeof(item));
            continue;
        }
        if (b->state_save_dirty) {
            b->state_save_dirty = false;
            uint64_t snap_gen = __atomic_load_n(&b->state_save_published_gen, __ATOMIC_RELAXED);
            bool stale_marker = (b->persisted_lockout_marker_active && !fp_state_is_locked_now_locked(b));
            bool already_persisted = (b->state_persisted_valid &&
                                      snap_gen > 0ULL &&
                                      b->state_persisted_gen == snap_gen &&
                                      !stale_marker);
            struct fp_state_save_snap snap;
            bool do_io = (b->state_dir[0] != '\0' && b->state_clean_or_loaded && !already_persisted);
            if (already_persisted) {
                b->state_save_skips_clean++;
            }
            if (do_io) {
                build_state_save_snap_locked(b, snap_gen, &snap);
            }
            pthread_mutex_unlock(&b->mu);
            if (do_io) {
                uint64_t t0 = mono_ms_now();
                bool skipped = false;
                bool marker_active = false;
                bool ok = write_state_save_snap_io(b, &snap, true, &skipped, &marker_active);
                wipe_bytes(&snap, sizeof(snap));
                uint64_t t1 = mono_ms_now();
                pthread_mutex_lock(&b->mu);
                uint64_t cur_pub = __atomic_load_n(&b->state_save_published_gen, __ATOMIC_RELAXED);
                if (ok) {
                    b->state_save_writes++;
                    b->state_save_async_writes++;
                    if (cur_pub == snap_gen) {
                        b->state_persisted_gen = snap_gen;
                        b->state_persisted_valid = true;
                        b->persisted_lockout_marker_active = marker_active;
                    }
                } else if (!skipped && cur_pub == snap_gen) {
                    b->state_persisted_valid = false;
                    if (marker_active) {
                        b->persisted_lockout_marker_active = true;
                    }
                    bridge_diag_log(b, "auth_state_save_async_err gen=%llu",
                                    (unsigned long long)snap_gen);
                }
                pthread_mutex_unlock(&b->mu);
                if (t1 >= t0 && (t1 - t0) >= 200ULL) {
                    bridge_diag_log(b, "hal_work_slow kind=state_save ms=%llu",
                                    (unsigned long long)(t1 - t0));
                }
            }
            continue;
        }
        if (b->hal_reprobe_queued) {
            bool force = b->hal_reprobe_force;
            b->hal_reprobe_queued = false;
            b->hal_reprobe_force = false;
            pthread_mutex_unlock(&b->mu);
            uint64_t t0 = mono_ms_now();
            reprobe_hardware_backends_if_needed(b, force);
            uint64_t t1 = mono_ms_now();
            if (t1 >= t0 && (t1 - t0) >= 200ULL) {
                bridge_diag_log(b, "hal_work_slow kind=reprobe force=%d ms=%llu",
                                force ? 1 : 0, (unsigned long long)(t1 - t0));
            }
            continue;
        }
        if (b->hal_alive_check_queued) {
            b->hal_alive_check_queued = false;
            if (!b->stop_flag && !b->wd_recovering && b->mfp_aidl_ready != 0u && b->hal) {
                uint64_t t0 = mono_ms_now();
                bool stale = false;
                bool alive = probe_hal_alive_releasing_mu(b, &stale);
                uint64_t t1 = mono_ms_now();
                if (!stale && !alive && !b->stop_flag && !b->wd_recovering && b->mfp_aidl_ready != 0u) {
                    handle_dead_hal_locked(b, "mfp_daemon_died_pin_fallback");
                }
                if (t1 >= t0 && (t1 - t0) >= 200ULL) {
                    bridge_diag_log(b, "hal_work_slow kind=alive_check alive=%d ms=%llu",
                                    alive ? 1 : 0, (unsigned long long)(t1 - t0));
                }
            }
            pthread_mutex_unlock(&b->mu);
            continue;
        }
        pthread_mutex_unlock(&b->mu);
    }
    return NULL;
}

static int32_t handle_client_req(struct dijun_fp_bridge *b, int cfd,
                                 uint32_t peer_uid, int32_t peer_pid,
                                 const struct dijun_sc_hdr *hdr,
                                 const uint8_t *req, uint32_t req_len)
{
    uint8_t resp[512];
    uint32_t rlen = 0u;
    int32_t rc = 0;
    struct deferred_hal_call def;
    memset(&def, 0, sizeof(def));

    if (hdr->msg_type == DIJUN_MSG_PING_PONG) {
        (void)send_frame_fd(cfd, DIJUN_MSG_PING_PONG, hdr->opcode, hdr->req_id, 0, NULL, 0u);
        return 0;
    }

    if (hdr->opcode == DIJUN_FP_OP_GET_EXECUTOR_INFO ||
        hdr->opcode == DIJUN_FP_OP_GET_HW_STATUS) {
        enqueue_hal_reprobe(b, true);
    }

    pthread_mutex_lock(&b->mu);
    if (b->stop_flag) {
        pthread_mutex_unlock(&b->mu);
        return -ESHUTDOWN;
    }
    refresh_lockout_locked(b);
    bool pin_reset_hal = false;
    (void)fp_poll_pin_unlock_reset_locked(b, &pin_reset_hal);

    switch (hdr->opcode) {
    case DIJUN_FP_OP_GET_EXECUTOR_INFO: {
        struct dijun_fp_info_resp inf;
        memset(&inf, 0, sizeof(inf));
        inf.sensor_id        = 1u;
        inf.ultrasonic_flag  = 1u;
        inf.executor_matcher = 0x0101u;
        inf.max_template_acl = DIJUN_MAX_FP_TEMPLATES;
        inf.executor_role    = 3;
        inf.auth_type        = 4;
        inf.esl              = 3; /* ESL3 unlocks ATL4 (40000) */
        memcpy(inf.public_key, b->pub_key, 32u);
        snprintf(inf.sensor_info, sizeof(inf.sensor_info), "%s", b->sensor_info_json);
        memcpy(resp, &inf, sizeof(inf));
        rlen = (uint32_t)sizeof(inf);
        break;
    }

    case DIJUN_FP_OP_GET_HW_STATUS: {
        struct dijun_fp_hw_status_resp st;
        memset(&st, 0, sizeof(st));
        st.mfp_aidl_ready          = b->mfp_aidl_ready;
        st.mi_fp_dev_ready         = b->mi_fp_dev_ready;
        st.netlink_ready           = b->netlink_ready;
        st.fingerdown_sysfs_ready  = b->fingerdown_sysfs_ready;
        uint32_t ecnt = 0u;
        for (int i = 0; i < DIJUN_MAX_FP_TEMPLATES; ++i) {
            if (b->tmpls[i].valid && b->tmpls[i].hw_fid != 0u) ecnt++;
        }
        st.enrolled_count           = ecnt;
        st.netlink_irq_count        = b->netlink_irq_count;
        st.long_press_threshold_ms  = b->long_press_threshold_ms;
        st.long_press_trigger_count = b->wheel_trigger_count;
        st.oled_hbm_spot_requested  = 0u;
        uint32_t fw_flags = (b->fw_info_byte & 0xFFFFu);
        if (b->op.active) {
            fw_flags |= DIJUN_FP_FW_FLAG_ACTIVE_OP;
            if (b->op.op_kind == DIJUN_FP_OP_ENROLL_START) {
                fw_flags |= DIJUN_FP_FW_FLAG_ENROLL_OP;
            }
        }
        st.fw_info_byte             = fw_flags;
        snprintf(st.build_tag, sizeof(st.build_tag), "%s", DIJUN_FP_BRIDGE_BUILD_TAG);
        memcpy(resp, &st, sizeof(st));
        rlen = (uint32_t)sizeof(st);
        break;
    }

    case DIJUN_FP_OP_GET_PROPERTY: {
        struct dijun_fp_prop_resp pr;
        memset(&pr, 0, sizeof(pr));
        pr.auth_sub_type       = 20000ULL;
        pr.lockout_duration_ms = b->lockout_ms;
        pr.remain_attempts     = b->remain_attempts;
        snprintf(pr.enrollment_progress, sizeof(pr.enrollment_progress), "%s",
                 b->last_enroll_progress[0] == '{' ? b->last_enroll_progress : DIJUN_FP_ENROLL_PROGRESS_IDLE_JSON);
        snprintf(pr.sensor_info, sizeof(pr.sensor_info), "%s", b->sensor_info_json);
        memcpy(resp, &pr, sizeof(pr));
        rlen = (uint32_t)sizeof(pr);
        break;
    }

    case DIJUN_FP_OP_ENROLL_START: {
        if (!req || req_len < sizeof(struct dijun_fp_enroll_req)) {
            rc = -EINVAL;
            break;
        }
        struct dijun_fp_enroll_req er;
        memcpy(&er, req, sizeof(er));
        /* W43 P0-1: Reject synthetic non-zero sample_id OR missing real hardware HAL */
        if (er.finger_sample_id != 0ULL) {
            emit_enroll_reject_locked(b, cfd, er.schedule_id, "synthetic_sample_forbidden");
            break;
        }
        if (b->wd_recovering) {
            rc = -EAGAIN;
            break;
        }
        memset(&b->op, 0, sizeof(b->op));
        b->pending_post_enroll_cleanup = false;
        b->auth_workmode_wd_armed      = false;
        b->auth_workmode_seen          = false;
        b->early_1022_seen             = false;
        b->early_1022_ms               = 0ULL;
        b->wd_suppress_cancel_err      = false;
        b->wd_suppress_until_ms        = 0ULL;
        b->op_gen++;
        b->hal_ptr_down_sent    = false;
        b->auth_hal_idle_rearms = 0u;
        b->op.active            = true;
        b->op.owner_fd    = cfd;
        b->op.op_kind     = DIJUN_FP_OP_ENROLL_START;
        b->op.schedule_id = er.schedule_id;
        b->op.challenge   = er.challenge;
        b->op.user_id     = er.user_id ? er.user_id : 100u;
        b->op.total_steps = er.total_steps ? er.total_steps : 4u;

        bool enroll_need_reprobe = (b->mfp_aidl_ready == 0u) || !b->hal ||
                                   !dijun_goodix_hal_is_locally_ready(b->hal);
        if (!enroll_need_reprobe) {
            (void)sync_enroll_active_locked(b, true, true);
            mpay_write_flag(b, "enroll_active", true);
            b->mpay_host_fp_busy = true;
            mpay_write_flag(b, "host_fp_busy", true);
        }
        def.mpay_preempt_reason = DIJUN_MPAY_REVOKE_HOST_FP_PREEMPT;
        snprintf(def.mpay_ctl_sock, sizeof(def.mpay_ctl_sock), "%s", b->mpay_host_ctl_sock);
        def.act          = DEF_HAL_ENROLL;
        def.need_reprobe = enroll_need_reprobe;
        def.uid          = b->op.user_id;
        def.chal_or_op   = er.challenge;
        def.sched_id     = er.schedule_id;
        def.op_gen       = b->op_gen;
        memcpy(def.key, b->hmac_key, 32u);
        break;
    }

    case DIJUN_FP_OP_AUTHENTICATE:
    case DIJUN_FP_OP_IDENTIFY: {
        if (!req || req_len < sizeof(struct dijun_fp_auth_req)) {
            rc = -EINVAL;
            break;
        }
        struct dijun_fp_auth_req ar;
        memcpy(&ar, req, sizeof(ar));
        uint32_t tcnt = (hdr->opcode == DIJUN_FP_OP_IDENTIFY) ? 0u : ar.template_count;

        /* W43 P0-1: Synthetic sample_id != 0ULL is strictly forbidden and immediately rejected! */
        if (ar.finger_sample_id != 0ULL) {
            emit_auth_reject_locked(b, cfd, hdr->opcode, ar.schedule_id, 100u, true, "synthetic_sample_forbidden");
            break;
        }
        if (b->templates_locked || b->remain_attempts <= 0 || b->lockout_ms > 0) {
            emit_auth_reject_locked(b, cfd, hdr->opcode, ar.schedule_id, 100u, false, "already_locked");
            break;
        }
        if (b->wd_recovering) {
            rc = -EAGAIN;
            break;
        }

        clear_active_op_locked(b);
        mpay_ensure_state_synced_locked(b);
        mpay_refresh_pin_unlock_locked(b);

        bool anco_fg_now = (mpay_read_flag(b->mpay_state_dir, "anco_fg_active") == 1);
        uint64_t active_lease_id = 0ULL;
        bool lease_now = mpay_read_u64(b->mpay_state_dir, "lease_active", &active_lease_id) &&
                         (active_lease_id > 0ULL);
        /* Container payment via native UserAuthBroker strictly sends DIJUN_FP_OP_AUTHENTICATE;
         * 1:N DIJUN_FP_OP_IDENTIFY is ALWAYS a host biometric path and MUST preempt any lease. */
        bool is_container_pay = (hdr->opcode == DIJUN_FP_OP_AUTHENTICATE) &&
                                dijun_fp_is_container_payment_session(
                                    b->mpay_host_unlocked, b->screen_state, anco_fg_now, lease_now);

        uint64_t hal_chal = ar.challenge;
        if (is_container_pay) {
            /* Scenario 4: container payment via native UserAuthBroker + Widget -> NEVER self-kill! */
            b->mpay_host_fp_busy = false;
            mpay_write_flag(b, "host_fp_busy", false);
            if (hal_chal == 0ULL) {
                bool fb_en = b->mpay_allow_soter_zero_op_fallback ||
                             (mpay_read_flag(b->mpay_state_dir, "soter_zero_op_fallback") == 1);
                uint64_t sess_lease_id = 0ULL;
                uint32_t sess_uid = 0u;
                int64_t soter_sess = 0;
                /* P1-7: Strictly bind chal==0 fallback to the EXACT active lease_id & non-zero UID! */
                if (fb_en &&
                    mpay_read_soter_session(b->mpay_state_dir, &sess_lease_id, &sess_uid, &soter_sess) &&
                    sess_lease_id == active_lease_id && sess_uid != 0u && soter_sess != 0) {
                    hal_chal = (uint64_t)soter_sess;
                }
            }
        } else {
            /* Scenarios 1 & 3: lockscreen / screen-off / host foreground auth -> < 25ms hard preempt */
            b->mpay_host_fp_busy = true;
            mpay_write_flag(b, "host_fp_busy", true);
            def.mpay_preempt_reason = (!b->mpay_host_unlocked)
                                      ? DIJUN_MPAY_REVOKE_HOST_LOCKED
                                      : ((b->screen_state == 0)
                                         ? DIJUN_MPAY_REVOKE_DISPLAY_OFF
                                         : DIJUN_MPAY_REVOKE_HOST_FP_PREEMPT);
            snprintf(def.mpay_ctl_sock, sizeof(def.mpay_ctl_sock), "%s", b->mpay_host_ctl_sock);
        }

        bool flush_post_enroll_rev = false;
        if (b->pending_post_enroll_cleanup) {
            flush_post_enroll_rev = (b->post_enroll_hal_gen == b->hal_gen);
            b->pending_post_enroll_cleanup = false;
        }
        b->auth_workmode_wd_armed   = false;
        b->auth_workmode_seen       = false;
        b->op_gen++;
        b->hal_ptr_down_sent        = false;
        b->auth_hal_idle_rearms     = 0u;
        b->op.active                = true;
        b->op.owner_fd              = cfd;
        b->op.op_kind               = hdr->opcode;
        b->op.schedule_id           = ar.schedule_id;
        b->op.challenge             = ar.challenge;
        b->op.ta_expected_challenge = hal_chal;
        b->op.template_count        = tcnt > 8u ? 8u : tcnt;
        memcpy(b->op.template_ids, ar.template_ids, sizeof(b->op.template_ids));
        uint32_t hint_uid           = (ar.end_after_first_fail >> 16) & 0xFFFFu;
        b->op.user_id               = hint_uid;
        b->op.user_id               = resolve_op_uid_locked(b);

        bool auth_need_reprobe = (b->mfp_aidl_ready == 0u) || !b->hal ||
                                 !dijun_goodix_hal_is_locally_ready(b->hal);
        def.act                = DEF_HAL_AUTH;
        def.need_reprobe       = auth_need_reprobe;
        def.pre_revoke_chal    = flush_post_enroll_rev;
        def.auto_reset_lockout = b->hw_lockout_dirty;
        def.uid                = b->op.user_id;
        def.tcnt               = b->op.template_count;
        def.chal_or_op         = hal_chal;
        def.sched_id           = ar.schedule_id;
        def.op_gen             = b->op_gen;
        def.px                 = b->last_touch_x;
        def.py                 = b->last_touch_y;
        def.minor              = b->last_touch_minor ? b->last_touch_minor : 64u;
        def.major              = b->last_touch_major ? b->last_touch_major : 64u;
        memcpy(def.key, b->hmac_key, 32u);
        b->hal_ptr_down_sent = false;
        if (!auth_need_reprobe) {
            /* R3.3-A 1B: Fresh Authenticate session has not received onPointerDown yet.
             * Widen blind-unlock held-finger replay window from 450ms to 1500ms to cover
             * cold OLED panel resume + SceneBoard lockscreen arming latency without lifting. */
            uint64_t now_auth_ms = mono_ms_now();
            if (b->finger_down && now_auth_ms >= b->press_down_ms &&
                (now_auth_ms - b->press_down_ms) <= 1500ULL) {
                def.replay_ptr_down    = true;
                def.from_lpwg          = b->last_touch_from_lpwg;
                def.early_1022_restart = consume_early_1022_restart_locked(
                    b, true, def.from_lpwg, now_auth_ms);
                b->hal_ptr_down_sent   = true;
            } else {
                (void)consume_early_1022_restart_locked(b, false, false, now_auth_ms);
            }
        }
        bridge_diag_log(b, "AUTH_START sched=%llu uid=%u tcnt=%u mfp_ready=0x%x op_gen=%llu kind=0x%04x replay=%d early1022_restart=%d",
                        (unsigned long long)ar.schedule_id, b->op.user_id, b->op.template_count,
                        b->mfp_aidl_ready, (unsigned long long)b->op_gen,
                        (unsigned)hdr->opcode, def.replay_ptr_down ? 1 : 0,
                        def.early_1022_restart ? 1 : 0);
        /* Note: if mfp_aidl_ready == 0, op stays armed silently until either Cancel() arrives
         * (e.g., user enters 6-digit PIN!) OR a touch arrives (which triggers Fail-Closed reject). */
        break;
    }

    case DIJUN_FP_OP_CANCEL: {
        if (!req || req_len < sizeof(struct dijun_fp_cancel_req)) {
            rc = -EINVAL;
            break;
        }
        struct dijun_fp_cancel_req cr;
        memcpy(&cr, req, sizeof(cr));
        if (b->op.active && (cr.schedule_id == 0ULL || b->op.schedule_id == cr.schedule_id)) {
            struct dijun_fp_async_evt ev;
            memset(&ev, 0, sizeof(ev));
            ev.evt_kind           = DIJUN_FP_EVT_RESULT;
            ev.result_or_tip_code = 2;
            int cancel_fd = b->op.owner_fd;
            uint16_t cancel_kind = b->op.op_kind;
            ev.schedule_id        = b->op.schedule_id;
            ev.remain_attempts    = b->remain_attempts;
            ev.oled_hbm_spot      = 0u;
            bool was_ptr_down     = b->hal_ptr_down_sent;
            b->hal_ptr_down_sent  = false;
            b->auth_workmode_wd_armed = false;
            uint64_t cancel_op_gen = b->op_gen;
            clear_active_op_locked(b);
            b->op_gen++;
            (void)send_frame_fd(cancel_fd, DIJUN_MSG_ASYNC_EVT, cancel_kind, 0u, 0, &ev, sizeof(ev));
            if (b->mfp_aidl_ready != 0u) {
                if (!b->wd_recovering) {
                    def.act              = DEF_HAL_CANCEL;
                    def.op_gen           = cancel_op_gen;
                    def.need_ptr_up      = was_ptr_down;
                    def.need_revoke_chal = (cancel_kind == DIJUN_FP_OP_ENROLL_START);
                } else {
                    b->wd_pending_cancel        = true;
                    b->wd_pending_cancel_ptr_up |= was_ptr_down;
                    b->wd_pending_cancel_revoke |= (cancel_kind == DIJUN_FP_OP_ENROLL_START);
                    bridge_diag_log(b, "auth_workmode_recovery cancel_deferred_pending op_gen=%llu",
                                    (unsigned long long)b->op_gen);
                }
            }
        }
        break;
    }

    case DIJUN_FP_OP_DELETE: {
        if (!req || req_len < sizeof(struct dijun_fp_delete_req)) {
            rc = -EINVAL;
            break;
        }
        struct dijun_fp_delete_req dr;
        memcpy(&dr, req, sizeof(dr));
        for (uint32_t k = 0; k < dr.template_count && k < 8u; ++k) {
            uint64_t del_tid = dr.template_ids[k];
            for (int i = 0; i < DIJUN_MAX_FP_TEMPLATES; ++i) {
                if (b->tmpls[i].valid && b->tmpls[i].template_id == del_tid) {
                    if (b->tmpls[i].hw_fid != 0u && def.fid_cnt < 8u) {
                        def.fids[def.fid_cnt++] = b->tmpls[i].hw_fid;
                    }
                    if (b->ta_enum_valid) {
                        for (uint32_t j = 0u; j < b->ta_enum_count && j < 16u; ++j) {
                            if (b->ta_enum_fids[j] == b->tmpls[i].hw_fid) {
                                b->ta_enum_fids[j] = 0u;
                            }
                        }
                    }
                    wipe_bytes(&b->tmpls[i], sizeof(b->tmpls[i]));
                }
            }
            if (b->auth_tmpls_valid) {
                uint32_t w = 0u;
                for (uint32_t a = 0u; a < b->auth_tmpl_count && a < 8u; ++a) {
                    if (b->auth_tmpl_ids[a] != del_tid) {
                        b->auth_tmpl_ids[w++] = b->auth_tmpl_ids[a];
                    }
                }
                b->auth_tmpl_count = w;
            }
        }
        save_state_locked(b);
        if (def.fid_cnt > 0u && b->mfp_aidl_ready != 0u) {
            if (!b->wd_recovering) {
                def.act = DEF_HAL_REMOVE;
            } else {
                queue_orphan_remove_fids_locked(b, def.fids, def.fid_cnt);
            }
        }
        break;
    }

    case DIJUN_FP_OP_SET_CACHED_TMPLS: {
        if (!req || req_len < sizeof(struct dijun_fp_delete_req)) {
            rc = -EINVAL;
            break;
        }
        struct dijun_fp_delete_req dr;
        memcpy(&dr, req, sizeof(dr));
        if (dr.template_count > 8u) {
            rc = -EINVAL;
            break;
        }
        if (dr.template_count == 0u) {
            uint32_t local_cnt = 0u;
            for (int i = 0; i < DIJUN_MAX_FP_TEMPLATES; ++i) {
                if (b->tmpls[i].valid) local_cnt++;
            }
            if (local_cnt > 0u || !b->state_clean_or_loaded) {
                /* Hard Fail-Closed anti-wipe guard: never purge enrolled templates on an empty sync
                 * when local templates exist or persisted state failed to open/verify. */
                bridge_diag_log(b, "set_cached_tmpls_empty_kept local_cnt=%u ta_cnt=%u state_ok=%d",
                                local_cnt, b->ta_enum_count, b->state_clean_or_loaded ? 1 : 0);
                break;
            }
            b->auth_tmpls_valid = true;
            b->auth_tmpl_count  = 0u;
            memset(b->auth_tmpl_ids, 0, sizeof(b->auth_tmpl_ids));
            uint32_t rm_fids[8];
            uint32_t rm_cnt = 0u;
            reconcile_cached_tmpls_locked(b, rm_fids, &rm_cnt);
            bridge_diag_log(b, "set_cached_tmpls_empty_clean ta_valid=%d ta_cnt=%u rm_cnt=%u",
                            b->ta_enum_valid ? 1 : 0, b->ta_enum_count, rm_cnt);
            if (rm_cnt > 0u) {
                if (b->mfp_aidl_ready != 0u && !b->wd_recovering) {
                    def.act = DEF_HAL_REMOVE;
                    def.fid_cnt = rm_cnt;
                    memcpy(def.fids, rm_fids, rm_cnt * sizeof(uint32_t));
                } else {
                    queue_orphan_remove_fids_locked(b, rm_fids, rm_cnt);
                }
            }
            break;
        }
        bool ids_valid = true;
        for (uint32_t k = 0u; k < dr.template_count; ++k) {
            if (dr.template_ids[k] == 0ULL) {
                ids_valid = false;
                break;
            }
        }
        if (!ids_valid) {
            rc = -EINVAL;
            break;
        }
        uint64_t dedup_ids[8];
        uint32_t dedup_cnt = 0u;
        memset(dedup_ids, 0, sizeof(dedup_ids));
        for (uint32_t k = 0u; k < dr.template_count; ++k) {
            bool dup = false;
            for (uint32_t j = 0u; j < dedup_cnt; ++j) {
                if (dedup_ids[j] == dr.template_ids[k]) {
                    dup = true;
                    break;
                }
            }
            if (!dup) {
                dedup_ids[dedup_cnt++] = dr.template_ids[k];
            }
        }
        b->auth_tmpls_valid = true;
        b->auth_tmpl_count  = dedup_cnt;
        memset(b->auth_tmpl_ids, 0, sizeof(b->auth_tmpl_ids));
        memcpy(b->auth_tmpl_ids, dedup_ids, dedup_cnt * sizeof(uint64_t));

        uint32_t rm_fids[8];
        uint32_t rm_cnt = 0u;
        reconcile_cached_tmpls_locked(b, rm_fids, &rm_cnt);
        if (rm_cnt > 0u) {
            if (b->mfp_aidl_ready != 0u && !b->wd_recovering) {
                def.act = DEF_HAL_REMOVE;
                def.fid_cnt = rm_cnt;
                memcpy(def.fids, rm_fids, rm_cnt * sizeof(uint32_t));
            } else {
                queue_orphan_remove_fids_locked(b, rm_fids, rm_cnt);
            }
        }
        break;
    }

    case DIJUN_FP_OP_SCREEN_COMMAND: {
        if (!req || req_len < sizeof(struct dijun_fp_screen_cmd_req)) {
            rc = -EINVAL;
            break;
        }
        struct dijun_fp_screen_cmd_req sc;
        memcpy(&sc, req, sizeof(sc));
        if (sc.command_id == DIJUN_FP_CMD_SCREEN_ON) {
            b->screen_state = 1;
            mpay_ensure_state_synced_locked(b);
            mpay_refresh_pin_unlock_locked(b);
            if (b->mfp_aidl_ready != 0u) {
                if (!b->wd_recovering) {
                    def.act       = DEF_HAL_SCREEN_STATE;
                    def.screen_on = true;
                } else {
                    b->wd_pending_screen_state = true;
                    b->wd_pending_screen_on    = true;
                    wake_bridge_loop_locked(b);
                }
            }
        } else if (sc.command_id == DIJUN_FP_CMD_SCREEN_OFF) {
            b->screen_state = 0;
            b->mpay_host_unlocked = false;
            b->mpay_last_screen_off_boot_ms = mpay_boottime_ms_now();
            (void)mpay_write_host_unlocked_sync_locked(b);
            mpay_write_boot_ts(b, "last_screen_off_ms", b->mpay_last_screen_off_boot_ms);
            def.mpay_preempt_reason = DIJUN_MPAY_REVOKE_DISPLAY_OFF;
            snprintf(def.mpay_ctl_sock, sizeof(def.mpay_ctl_sock), "%s", b->mpay_host_ctl_sock);
            if (b->mfp_aidl_ready != 0u) {
                if (!b->wd_recovering) {
                    def.act       = DEF_HAL_SCREEN_STATE;
                    def.screen_on = false;
                } else {
                    b->wd_pending_screen_state = true;
                    b->wd_pending_screen_on    = false;
                    wake_bridge_loop_locked(b);
                }
            }
        } else if (sc.command_id == DIJUN_FP_CMD_LOCK_TEMPLATE) {
            b->templates_locked    = 1u;
            b->remain_attempts     = 0;
            b->lockout_ms          = DIJUN_FP_LOCKOUT_MS;
            b->lockout_until_ms    = 0ULL;
            b->lockout_set_boot_ms = mpay_boottime_ms_now();
            b->hw_lockout_dirty    = true;
            save_state_locked(b);
        } else if (sc.command_id == DIJUN_FP_CMD_UNLOCK_TEMPLATE) {
            b->templates_locked    = 0u;
            b->remain_attempts     = DIJUN_FP_MAX_ATTEMPTS;
            b->lockout_ms          = 0;
            b->lockout_until_ms    = 0ULL;
            b->lockout_set_boot_ms = 0ULL;
            save_state_locked(b);
            if (b->mfp_aidl_ready != 0u) {
                if (!b->wd_recovering) {
                    def.act = DEF_HAL_RESET_LOCKOUT;
                    def.uid = 100u;
                    memcpy(def.key, b->hmac_key, 32u);
                } else {
                    b->pending_pin_reset_lockout = true;
                    b->pending_pin_reset_uid     = 100u;
                    wake_bridge_loop_locked(b);
                }
            }
        } else if (sc.command_id == DIJUN_FP_CMD_BLIND_MODE_ON) {
            b->blind_mode_override = 1;
            bridge_diag_log(b, "blind_mode_override=1");
        } else if (sc.command_id == DIJUN_FP_CMD_BLIND_MODE_OFF) {
            b->blind_mode_override = 0;
            bridge_diag_log(b, "blind_mode_override=0");
        } else if (sc.command_id == DIJUN_FP_CMD_SIM_FINGER_SAMPLE) {
            /* W43 SECURITY HARDENING: SIM_FINGER_SAMPLE is permanently disabled & Fail-Closed! */
            if (b->op.active) {
                int owner_fd = b->op.owner_fd;
                uint16_t op_kind = b->op.op_kind;
                uint64_t sched_id = b->op.schedule_id;
                uint32_t op_uid = resolve_op_uid_locked(b);
                clear_active_op_locked(b);
                if (op_kind == DIJUN_FP_OP_ENROLL_START) {
                    emit_enroll_reject_locked(b, owner_fd, sched_id, "sim_sample_disabled");
                } else {
                    emit_auth_reject_locked(b, owner_fd, op_kind, sched_id, op_uid, true, "sim_sample_disabled");
                }
            }
        }

        struct dijun_fp_screen_cmd_resp sr;
        memset(&sr, 0, sizeof(sr));
        sr.screen_state            = b->screen_state;
        sr.oled_hbm_spot_requested = 0u;
        sr.templates_locked        = b->templates_locked;
        sr.netlink_forwarded       = b->netlink_ready;
        memcpy(resp, &sr, sizeof(sr));
        rlen = (uint32_t)sizeof(sr);
        break;
    }

    case DIJUN_FP_OP_TOUCH_EVENT: {
        if (!req || req_len < sizeof(struct dijun_fp_touch_req)) {
            rc = -EINVAL;
            break;
        }
        struct dijun_fp_touch_req tr;
        memcpy(&tr, req, sizeof(tr));
        bool from_lpwg = ((tr.reserved & DIJUN_FP_TOUCH_FLAG_FROM_LPWG) != 0u);
        uint64_t ts = tr.event_mono_ms ? tr.event_mono_ms : mono_ms_now();

        struct dijun_fp_touch_resp tresp;
        memset(&tresp, 0, sizeof(tresp));
        tresp.oled_hbm_spot = 0u;

        if (tr.is_down) {
            /* Dual-mode screen-off power-save / low-battery (< 15% SOC) guard:
             * When screen is OFF (BRI=0) and effective blind_unlock is 0, completely
             * suppress ultrasonic touch scan so zero power is drawn until screen-on. */
            if (b->screen_state == 0 && tr.finger_sample_id == 0ULL) {
                struct dijun_fp_mode_state mst;
                if (!is_blind_unlock_effective_locked(b, &mst)) {
                    bridge_diag_log(b, "screen_off_powersave_suppressed cfg=%d soc=%d cutoff=%d",
                                    mst.configured_blind_unlock, mst.battery_soc_pct, mst.low_bat_cutoff_pct);
                    tresp.finger_is_down      = 0u;
                    tresp.active_op_completed = 0u;
                    tresp.matched_template_id = 0ULL;
                    tresp.wheel_trigger_count = b->wheel_trigger_count;
                    memcpy(resp, &tresp, sizeof(tresp));
                    rlen = (uint32_t)sizeof(tresp);
                    break;
                }
            }

            /* Non-blocking local readiness check before forwarding touch; full ping stays on hal_work_th. */
            if (!b->wd_recovering && b->mfp_aidl_ready != 0u && b->hal &&
                !dijun_goodix_hal_is_locally_ready(b->hal)) {
                b->mfp_aidl_ready = 0u;
                bridge_diag_log(b, "hal_dead_detected_on_touch -> failclosed_pin_fallback");
            }

            bool was_down              = b->finger_down;
            b->finger_down             = true;
            b->long_press_emitted      = false;
            b->press_uses_synthetic_ts = (tr.event_mono_ms != 0ULL);
            b->press_down_ms           = ts;
            b->last_touch_x            = tr.pos_x;
            b->last_touch_y            = tr.pos_y;
            b->last_touch_minor        = tr.minor_axis ? tr.minor_axis : 64u;
            b->last_touch_major        = tr.major_axis ? tr.major_axis : 64u;
            b->last_touch_from_lpwg    = from_lpwg;
            tresp.finger_is_down       = 1u;

            if (tr.finger_sample_id != 0ULL) {
                /* Attempt to smuggle non-zero sample_id inside touch event -> immediate reject! */
                if (b->op.active) {
                    int owner_fd = b->op.owner_fd;
                    uint16_t op_kind = b->op.op_kind;
                    uint64_t sched_id = b->op.schedule_id;
                    uint32_t op_uid = resolve_op_uid_locked(b);
                    clear_active_op_locked(b);
                    if (op_kind == DIJUN_FP_OP_ENROLL_START) {
                        emit_enroll_reject_locked(b, owner_fd, sched_id, "touch_nonzero_sample_forbidden");
                    } else {
                        emit_auth_reject_locked(b, owner_fd, op_kind, sched_id, op_uid, true, "touch_nonzero_sample_forbidden");
                    }
                    tresp.active_op_completed = 1u;
                }
            } else if (!was_down || (b->op.active && !b->hal_ptr_down_sent)) {
                if (b->mfp_aidl_ready != 0u) {
                    /* R3.1-E1 Fix 1: NEVER flood mfp-daemon with onPointerDown/onUiReady while
                     * screen is ON and no biometric operation is active. Only dispatch when an
                     * active op is running (or during screen-off blind-unlock pre-warm window,
                     * where HAL itself still guards ISession AIDL behind active_biometric_op). */
                    bool allow_ptr_down = b->op.active ||
                                          (b->screen_state == 0 &&
                                           is_blind_unlock_effective_locked(b, NULL));
                    if (allow_ptr_down && !b->wd_recovering) {
                        def.act              = DEF_HAL_PTR_DOWN;
                        def.op_gen           = b->op_gen;
                        def.ptr_down_prewarm = !b->op.active;
                        def.from_lpwg        = from_lpwg;
                        def.px               = tr.pos_x;
                        def.py               = tr.pos_y;
                        def.minor            = tr.minor_axis;
                        def.major            = tr.major_axis;
                        b->hal_ptr_down_sent = true;
                        fp_spec_preon_pub_locked(b, "touch_down");
                    } else {
                        bridge_diag_log(b, "ptr_down active_op=0 scr_on=%d lpwg=%d fod_press_rc=0 tx_rc=0 suppressed=1",
                                        b->screen_state ? 1 : 0, from_lpwg ? 1 : 0);
                    }
                } else if (b->op.active) {
                    /* W43 FAIL-CLOSED: Real Goodix HAL is offline -> NEVER fake match on 0ULL!
                     * Explicitly reject so user cannot bypass lockscreen with any finger! */
                    int owner_fd = b->op.owner_fd;
                    uint16_t op_kind = b->op.op_kind;
                    uint64_t sched_id = b->op.schedule_id;
                    uint32_t op_uid = resolve_op_uid_locked(b);
                    clear_active_op_locked(b);
                    if (op_kind == DIJUN_FP_OP_ENROLL_START) {
                        emit_enroll_reject_locked(b, owner_fd, sched_id, "touch_no_real_hal_failclosed");
                    } else {
                        emit_auth_reject_locked(b, owner_fd, op_kind, sched_id, op_uid, true, "touch_no_real_hal_failclosed");
                    }
                    tresp.active_op_completed = 1u;
                }
            }
        } else {
            uint32_t dur = 0u;
            if (b->finger_down && ts >= b->press_down_ms) {
                dur = (uint32_t)(ts - b->press_down_ms);
            }
            tresp.press_duration_ms = dur;
            if (b->finger_down && b->cfg.enable_long_press_wheel && dur >= b->long_press_threshold_ms) {
                emit_long_press_wheel_locked(b, cfd, dur);
                tresp.long_press_triggered = 1u;
            }
            b->finger_down          = false;
            b->last_touch_from_lpwg = false;
            b->long_press_emitted   = false;
            tresp.finger_is_down    = 0u;
            b->auth_press_1022_active = false;
            b->early_1022_seen        = false;
            b->early_1022_ms          = 0ULL;
            /* R12-P1: Keep speculative early_pre_on alive across normal quick-tap touch_up
             * while TEE match is pending; cancel only on AUTH_FAILED / too_fast / op_end. */
            if (b->auth_workmode_wd_armed && b->auth_workmode_press_deferred) {
                wake_bridge_loop_locked(b);
            }
            if (b->pending_post_enroll_cleanup && b->post_enroll_lift_ms == 0ULL) {
                b->post_enroll_lift_ms = mono_ms_now();
            }
            if (b->mfp_aidl_ready != 0u && !b->wd_recovering) {
                if (b->hal_ptr_down_sent || b->op.active) {
                    b->hal_ptr_down_sent = false;
                    def.act              = DEF_HAL_PTR_UP;
                    def.op_gen           = b->op_gen;
                } else {
                    bridge_diag_log(b, "ptr_up active_op=0 scr_on=%d fod_press_rc=0 tx_rc=0 suppressed=1",
                                    b->screen_state ? 1 : 0);
                }
            } else {
                b->hal_ptr_down_sent = false;
            }
        }
        tresp.matched_template_id = 0ULL; /* Never leak/report match on raw touch response */
        tresp.wheel_trigger_count = b->wheel_trigger_count;
        memcpy(resp, &tresp, sizeof(tresp));
        rlen = (uint32_t)sizeof(tresp);
        break;
    }

    default:
        rc = -ENOTSUP;
        break;
    }

    if (pin_reset_hal) {
        if (def.act == DEF_HAL_NONE && !b->wd_recovering) {
            def.act = DEF_HAL_RESET_LOCKOUT;
            def.uid = 100u;
            memcpy(def.key, b->hmac_key, 32u);
        } else if (def.act != DEF_HAL_AUTH && def.act != DEF_HAL_RESET_LOCKOUT) {
            b->pending_pin_reset_lockout = true;
            b->pending_pin_reset_uid     = 100u;
            wake_bridge_loop_locked(b);
        }
    }

    const char *op_tier = dijun_fp_opcode_tier(hdr->opcode);
    if (rc != 0 || strcmp(op_tier, "biometric_priv") == 0) {
        bridge_diag_log(b, "rpc_audit peer_uid=%u peer_pid=%d op=0x%04x tier=%s req_len=%u rc=%d",
                        peer_uid, peer_pid, (unsigned)hdr->opcode, op_tier, req_len, rc);
    }

    pthread_mutex_unlock(&b->mu);

    /* Stage S4-W1 [Blocker-1]: Complete bounded (<20ms unified deadline) host payment preemption
     * BEFORE returning the synchronous RPC ACK or starting Goodix HAL, verifying the 32B ACK. */
    if (def.mpay_preempt_reason != 0u && def.mpay_ctl_sock[0]) {
        int prc = mpay_send_host_preempt_notify(b, def.mpay_ctl_sock, def.mpay_preempt_reason);
        if (prc < 0) {
            bridge_diag_log(b, "mpay_preempt_barrier_err reason=%u rc=%d (on_disk_flags_published=1)",
                            def.mpay_preempt_reason, prc);
        }
    }

    /* Send synchronous RPC acknowledgement FIRST before triggering HAL actions that may
     * synchronously fire async callbacks on the same socket! */
    (void)send_frame_fd(cfd, DIJUN_MSG_RESP, hdr->opcode, hdr->req_id, rc,
                        rlen > 0u ? resp : NULL, rlen);

    if (def.act != DEF_HAL_NONE) {
        enqueue_hal_call(b, &def);
        wipe_bytes(def.key, sizeof(def.key));
    }
    return 0;
}

static bool peer_uid_allowed(struct dijun_fp_bridge *b, int cfd,
                             uint32_t *out_uid, int32_t *out_pid)
{
    struct ucred cred;
    socklen_t clen = sizeof(cred);
    memset(&cred, 0, sizeof(cred));
    errno = 0;
    int gsrc = getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &clen);
    if (gsrc != 0 || clen != sizeof(cred)) {
        int serr = (gsrc != 0) ? errno : EPROTO;
        bridge_diag_log(b, "peer_cred_denied reason=getsockopt_err errno=%d clen=%u tier=connect",
                        serr, (unsigned)clen);
        return false;
    }
    if (out_uid) *out_uid = (uint32_t)cred.uid;
    if (out_pid) *out_pid = (int32_t)cred.pid;
    if (dijun_fp_uid_is_allowed((uint32_t)cred.uid, b->cfg.allow_self_uid, (uint32_t)geteuid())) {
        return true;
    }
    /* Zero-block peek of pending frame opcode for tiered rejection audit (never executes handler) */
    uint16_t peek_op = 0u;
    bool has_op = false;
    struct dijun_sc_hdr phdr;
    memset(&phdr, 0, sizeof(phdr));
    ssize_t pr = recv(cfd, &phdr, sizeof(phdr), MSG_PEEK | MSG_DONTWAIT);
    if (pr >= (ssize_t)sizeof(phdr) && phdr.magic == DIJUN_SC_MAGIC && phdr.version == DIJUN_SC_VERSION) {
        peek_op = phdr.opcode;
        has_op = true;
    }
    const char *tier = has_op ? dijun_fp_opcode_tier(peek_op) : "connect";
    uint32_t dcnt = __atomic_add_fetch(&b->peer_deny_count, 1u, __ATOMIC_RELAXED);
    bridge_diag_log(b,
                    "peer_cred_denied reason=uid_not_allowed peer_uid=%u peer_gid=%u peer_pid=%d "
                    "op=0x%04x has_op=%d tier=%s deny_cnt=%u%s",
                    (unsigned)cred.uid, (unsigned)cred.gid, (int)cred.pid,
                    (unsigned)peek_op, has_op ? 1 : 0, tier, dcnt,
                    (cred.uid == 1000u) ? " expected_uid=1115" : "");
    return false;
}

static void poll_sysfs_fingerdown_locked(struct dijun_fp_bridge *b)
{
    if (!b->fingerdown_sysfs_ready || b->cfg.test_hal_ops) {
        return;
    }
    int fd = open(b->fingerdown_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return;
    }
    char ch = '0';
    ssize_t r = read(fd, &ch, 1);
    close(fd);
    if (r <= 0) {
        return;
    }
    int state = (ch == '1') ? 1 : 0;
    if (state != b->last_sysfs_fingerdown) {
        b->last_sysfs_fingerdown = state;
        uint64_t now = mono_ms_now();
        if (state == 1) {
            b->finger_down        = true;
            b->long_press_emitted = false;
            b->press_down_ms      = now;
            /* W43: sysfs fingerdown NEVER performs software match; if no real HAL is online,
             * strictly Fail-Closed reject active auth! */
            if (b->mfp_aidl_ready == 0u && b->op.active) {
                int owner_fd = b->op.owner_fd;
                uint16_t op_kind = b->op.op_kind;
                uint64_t sched_id = b->op.schedule_id;
                uint32_t op_uid = resolve_op_uid_locked(b);
                clear_active_op_locked(b);
                if (op_kind == DIJUN_FP_OP_ENROLL_START) {
                    emit_enroll_reject_locked(b, owner_fd, sched_id, "sysfs_no_real_hal");
                } else {
                    emit_auth_reject_locked(b, owner_fd, op_kind, sched_id, op_uid, true, "sysfs_no_real_hal");
                }
            }
        } else if (b->finger_down) {
            uint32_t dur = (now >= b->press_down_ms) ? (uint32_t)(now - b->press_down_ms) : 0u;
            if (dur >= b->long_press_threshold_ms) {
                emit_long_press_wheel_locked(b, -1, dur);
            }
            b->finger_down        = false;
            b->long_press_emitted = false;
            b->early_1022_seen    = false;
            b->early_1022_ms      = 0ULL;
        }
    }
}

static void enforce_fp_sock_mode_0660(struct dijun_fp_bridge *b)
{
    if (!b || !b->sock_path[0] || b->bound_sock_ino == 0) {
        return;
    }
    uint64_t now = mono_ms_now();
    if (b->last_sock_perm_check_ms != 0ULL && now >= b->last_sock_perm_check_ms &&
        (now - b->last_sock_perm_check_ms) < 250ULL) {
        return;
    }
    b->last_sock_perm_check_ms = now;

    struct stat st;
    if (lstat(b->sock_path, &st) != 0 || !S_ISSOCK(st.st_mode) || st.st_ino != b->bound_sock_ino) {
        return;
    }
    bool need_gid = (geteuid() == 0 && st.st_gid != (gid_t)DIJUN_UID_FP_AUTH_HOST);
    bool need_mode = ((st.st_mode & 0777) != 0660);
    if (!need_gid && !need_mode) {
        return;
    }
    if (need_gid) {
        (void)lchown(b->sock_path, 0, (gid_t)DIJUN_UID_FP_AUTH_HOST);
    }
    if (need_mode) {
        if (chmod(b->sock_path, 0660) == 0) {
            bridge_diag_log(b, "sock_mode_healed_0660 path=%s prev_mode=0%03o",
                            b->sock_path, (unsigned)(st.st_mode & 0777));
        }
    }
}

static void *bridge_event_loop(void *raw)
{
    struct dijun_fp_bridge *b = (struct dijun_fp_bridge *)raw;

    for (;;) {
        pthread_mutex_lock(&b->mu);
        bool stop = b->stop_flag;
        bool has_active_op = b->op.active;
        bool has_pending_timers = b->pending_post_enroll_cleanup || b->auth_workmode_wd_armed || b->wd_recovering;
        /* Non-blocking local check under b->mu; blocking Binder ping/checkService runs on hal_work_th. */
        if (!stop && !b->wd_recovering && b->mfp_aidl_ready != 0u && b->hal) {
            if (!dijun_goodix_hal_is_locally_ready(b->hal)) {
                handle_dead_hal_locked(b, "mfp_daemon_died_pin_fallback");
                has_active_op = b->op.active;
            } else if (b->hal_work_running && !b->hal_alive_check_queued) {
                uint64_t now_al = mono_ms_now();
                uint64_t period_ms = b->op.active ? 25ULL : 200ULL;
                if (b->last_hal_alive_check_ms == 0ULL ||
                    (now_al >= b->last_hal_alive_check_ms &&
                     (now_al - b->last_hal_alive_check_ms) >= period_ms)) {
                    b->hal_alive_check_queued  = true;
                    b->last_hal_alive_check_ms = now_al;
                    pthread_cond_signal(&b->hal_work_cv);
                }
            }
        }
        /* RAII 120s timeout guard for read-only enroll_active state file (retries on transient write err) */
        uint64_t ea_limit = b->enroll_active_timeout_ms ? b->enroll_active_timeout_ms : DIJUN_FP_ENROLL_ACTIVE_TIMEOUT_MS;
        if (!stop && b->enroll_active_written == 1 && !b->enroll_active_timed_out &&
            b->enroll_active_since_ms > 0ULL) {
            uint64_t now_ea = mono_ms_now();
            if (now_ea >= b->enroll_active_since_ms &&
                (now_ea - b->enroll_active_since_ms) >= ea_limit) {
                if (sync_enroll_active_locked(b, false, false)) {
                    mpay_write_flag(b, "enroll_active", false);
                    b->enroll_active_timed_out = true;
                    bridge_diag_log(b, "enroll_active_timeout_reset limit_ms=%llu",
                                    (unsigned long long)ea_limit);
                }
            }
        }
        if (!stop) {
            mpay_ensure_state_synced_locked(b);
            if (b->screen_state == 1 && !b->mpay_host_unlocked) {
                mpay_refresh_pin_unlock_locked(b);
            }
            refresh_lockout_locked(b);
            (void)fp_poll_pin_unlock_reset_locked(b, NULL);
        }
        check_long_press_timer_locked(b);
        poll_sysfs_fingerdown_locked(b);
        int close_nl = -1;
        if (b->pending_close_nl_fd >= 0) {
            close_nl = b->pending_close_nl_fd;
            b->pending_close_nl_fd = -1;
        }
        int cur_nl_fd = b->nl_fd;
        pthread_mutex_unlock(&b->mu);
        if (close_nl >= 0) {
            close(close_nl);
        }
        if (stop) {
            break;
        }
        enqueue_hal_cleanup(b);
        check_auth_workmode_watchdog(b);
        enforce_fp_sock_mode_0660(b);
        enqueue_hal_reprobe(b, false);

        struct pollfd pfds[3 + DIJUN_FP_MAX_CLIENTS];
        int nfds = 0;
        pfds[nfds].fd = b->wake_pipe[0]; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++;
        pfds[nfds].fd = b->listen_fd;    pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++;
        int nl_idx = -1;
        if (cur_nl_fd >= 0) {
            nl_idx = nfds;
            pfds[nfds].fd = cur_nl_fd; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++;
        }
        int cli_base = nfds;
        int cli_map[DIJUN_FP_MAX_CLIENTS];
        for (int i = 0; i < DIJUN_FP_MAX_CLIENTS; ++i) {
            if (b->client_fds[i] >= 0) {
                cli_map[nfds - cli_base] = i;
                pfds[nfds].fd = b->client_fds[i];
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                nfds++;
            }
        }

        int poll_ms = (has_active_op || has_pending_timers) ? 15 : 50;
        int prc = poll(pfds, (nfds_t)nfds, poll_ms);
        if (prc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (prc == 0) {
            continue;
        }

        if ((pfds[0].revents & POLLIN) != 0) {
            uint8_t drain[32];
            while (read(b->wake_pipe[0], drain, sizeof(drain)) > 0) {}
            enqueue_hal_cleanup(b);
        }

        if (nl_idx >= 0 && (pfds[nl_idx].revents & POLLIN) != 0) {
            uint8_t nlbuf[256];
            ssize_t nr = recv(cur_nl_fd, nlbuf, sizeof(nlbuf), MSG_DONTWAIT);
            if (nr > 0) {
                pthread_mutex_lock(&b->mu);
                b->netlink_irq_count++;
                /* W43: Netlink IRQ is telemetry ONLY; NEVER advances enroll or unlocks auth! */
                pthread_mutex_unlock(&b->mu);
            }
        }

        if ((pfds[1].revents & POLLIN) != 0) {
            int cfd = accept4(b->listen_fd, NULL, NULL, SOCK_CLOEXEC);
            if (cfd >= 0) {
                uint32_t puid = UINT32_MAX;
                int32_t ppid = -1;
                if (!peer_uid_allowed(b, cfd, &puid, &ppid)) {
                    close(cfd);
                } else {
                    bool placed = false;
                    for (int i = 0; i < DIJUN_FP_MAX_CLIENTS; ++i) {
                        if (b->client_fds[i] < 0) {
                            b->client_fds[i]  = cfd;
                            b->client_uids[i] = puid;
                            b->client_pids[i] = ppid;
                            placed = true;
                            break;
                        }
                    }
                    if (!placed) {
                        bridge_diag_log(b, "peer_conn_dropped reason=max_clients peer_uid=%u peer_pid=%d",
                                        puid, ppid);
                        close(cfd);
                    }
                }
            }
        }

        for (int k = cli_base; k < nfds; ++k) {
            if (pfds[k].revents == 0) continue;
            int slot = cli_map[k - cli_base];
            int cfd = b->client_fds[slot];
            if (cfd < 0) continue;

            struct dijun_sc_hdr hdr;
            uint8_t payload[2048];
            struct iovec iov[2];
            iov[0].iov_base = &hdr;
            iov[0].iov_len  = sizeof(hdr);
            iov[1].iov_base = payload;
            iov[1].iov_len  = sizeof(payload);
            struct msghdr msg;
            memset(&msg, 0, sizeof(msg));
            msg.msg_iov    = iov;
            msg.msg_iovlen = 2;

            ssize_t r = recvmsg(cfd, &msg, MSG_CMSG_CLOEXEC);
            if (r <= 0) {
                bool need_hal_revoke = false;
                bool need_hal_ptr_up = false;
                bool queue_disc_cancel = false;
                uint64_t cancel_op_gen = 0ULL;
                pthread_mutex_lock(&b->mu);
                if (b->op.active && b->op.owner_fd == cfd) {
                    need_hal_revoke = (b->op.op_kind == DIJUN_FP_OP_ENROLL_START);
                    need_hal_ptr_up = b->hal_ptr_down_sent;
                    b->hal_ptr_down_sent = false;
                    cancel_op_gen = b->op_gen;
                    clear_active_op_locked(b);
                    b->op_gen++;
                    if (b->mfp_aidl_ready != 0u) {
                        if (!b->wd_recovering) {
                            if (b->hal) {
                                queue_disc_cancel = true;
                            }
                        } else {
                            b->wd_pending_cancel        = true;
                            b->wd_pending_cancel_ptr_up |= need_hal_ptr_up;
                            b->wd_pending_cancel_revoke |= need_hal_revoke;
                            bridge_diag_log(b, "auth_workmode_recovery disconnect_cancel_deferred_pending op_gen=%llu",
                                            (unsigned long long)b->op_gen);
                        }
                    }
                }
                if (b->mpay_host_unlocked_dirty || b->state_save_dirty) {
                    if (b->hal_work_running && !b->stop_flag) {
                        pthread_cond_signal(&b->hal_work_cv);
                    } else {
                        flush_dirty_state_sync_locked(b);
                    }
                }
                pthread_mutex_unlock(&b->mu);
                if (queue_disc_cancel) {
                    struct deferred_hal_call cdef;
                    memset(&cdef, 0, sizeof(cdef));
                    cdef.act              = DEF_HAL_CANCEL;
                    cdef.op_gen           = cancel_op_gen;
                    cdef.need_ptr_up      = need_hal_ptr_up;
                    cdef.need_revoke_chal = need_hal_revoke;
                    enqueue_hal_call(b, &cdef);
                }
                close(cfd);
                b->client_fds[slot]  = -1;
                b->client_uids[slot] = 0u;
                b->client_pids[slot] = -1;
                continue;
            }
            if ((size_t)r < sizeof(hdr) || hdr.magic != DIJUN_SC_MAGIC ||
                hdr.version != DIJUN_SC_VERSION ||
                hdr.payload_len > (uint32_t)((size_t)r - sizeof(hdr))) {
                bridge_diag_log(b, "rpc_proto_reject peer_uid=%u peer_pid=%d bytes=%zd",
                                b->client_uids[slot], b->client_pids[slot], r);
                (void)send_frame_fd(cfd, DIJUN_MSG_RESP, 0u, 0u, -EPROTO, NULL, 0u);
                continue;
            }
            enqueue_hal_cleanup(b);
            if (handle_client_req(b, cfd, b->client_uids[slot], b->client_pids[slot],
                                  &hdr, payload, hdr.payload_len) == -ESHUTDOWN) {
                break;
            }
        }
    }

    /* Clear active op before exit; client_fds are closed in dijun_fp_bridge_stop strictly AFTER
     * hal_work_th and wd_th have been joined so no worker can sendmsg() to a closed/reused fd. */
    pthread_mutex_lock(&b->mu);
    clear_active_op_locked(b);
    b->op_gen++;
    pthread_mutex_unlock(&b->mu);
    return NULL;
}

struct dijun_fp_bridge *dijun_fp_bridge_create(const struct dijun_fp_bridge_cfg *cfg)
{
    if (!cfg) {
        return NULL;
    }
    struct dijun_fp_bridge *b = (struct dijun_fp_bridge *)calloc(1, sizeof(*b));
    if (!b) {
        return NULL;
    }
    b->cfg          = *cfg;
    b->listen_fd    = -1;
    b->wake_pipe[0] = -1;
    b->wake_pipe[1] = -1;
    b->fp_dev_fd           = -1;
    b->nl_fd               = -1;
    b->pending_close_nl_fd = -1;
    for (int i = 0; i < DIJUN_FP_MAX_CLIENTS; ++i) {
        b->client_fds[i]  = -1;
        b->client_uids[i] = 0u;
        b->client_pids[i] = -1;
    }
    b->enroll_active_written = -1;
    b->enroll_active_timeout_ms = DIJUN_FP_ENROLL_ACTIVE_TIMEOUT_MS;
    pthread_mutex_init(&b->mu, NULL);
    pthread_mutex_init(&b->state_io_mu, NULL);
    pthread_mutex_init(&b->mpay_io_mu, NULL);
    pthread_cond_init(&b->hal_drain_cv, NULL);
    pthread_cond_init(&b->hal_work_cv, NULL);

    const char *sdir  = (cfg->sock_dir && cfg->sock_dir[0]) ? cfg->sock_dir : DIJUN_SC_SOCK_DIR;
    const char *sname = (cfg->sock_name && cfg->sock_name[0]) ? cfg->sock_name : DIJUN_FP_SOCK_NAME;
    snprintf(b->sock_path, sizeof(b->sock_path), "%s/%s", sdir, sname);
    if (cfg->state_dir && cfg->state_dir[0]) {
        snprintf(b->state_dir, sizeof(b->state_dir), "%s", cfg->state_dir);
    }
    {
        const char *m_env = getenv("DIJUN_FP_SIDECAR_DIAG_MIRROR");
#ifndef DIJUN_HOST_TEST_BUILD
        if (!m_env) {
            m_env = DIJUN_FP_SIDECAR_DIAG_MIRROR_DEFAULT;
        }
#endif
        if (m_env && m_env[0]) {
            snprintf(b->diag_mirror_path, sizeof(b->diag_mirror_path), "%s", m_env);
        }
    }
    snprintf(b->fp_dev_path, sizeof(b->fp_dev_path), "%s",
             (cfg->xiaomi_fp_dev && cfg->xiaomi_fp_dev[0]) ? cfg->xiaomi_fp_dev : "/dev/xiaomi-fp");
    snprintf(b->fingerdown_path, sizeof(b->fingerdown_path), "%s",
             (cfg->fingerdown_sysfs && cfg->fingerdown_sysfs[0])
                 ? cfg->fingerdown_sysfs
                 : "/sys/class/xiaomi_fp/xiaomi-fp/device/fingerdown");

    snprintf(b->fp_mode_conf_path, sizeof(b->fp_mode_conf_path), "%s",
             (cfg->fp_mode_conf_path && cfg->fp_mode_conf_path[0])
                 ? cfg->fp_mode_conf_path
                 : DIJUN_FP_MODE_CONF_DEFAULT);
    snprintf(b->battery_cap_path, sizeof(b->battery_cap_path), "%s",
             (cfg->battery_cap_path && cfg->battery_cap_path[0])
                 ? cfg->battery_cap_path
                 : DIJUN_FP_BAT_CAPACITY_DEFAULT);
    b->low_bat_cutoff_pct = (cfg->low_bat_cutoff_pct >= 0 && cfg->low_bat_cutoff_pct <= 80)
                            ? cfg->low_bat_cutoff_pct
                            : DIJUN_FP_LOW_BAT_CUTOFF_PCT;
    b->blind_mode_override = -1;

    int32_t y_permil = (cfg->sensor_y_permil_override >= 700 && cfg->sensor_y_permil_override <= 960)
                       ? cfg->sensor_y_permil_override
                       : DIJUN_FP_SENSOR_CENTER_Y_PERMIL;
    const char *touch_loc = (y_permil >= 880) ? "underScreenSensorLow" : "underScreenSensorHigh";
    snprintf(b->sensor_info_json, sizeof(b->sensor_info_json),
             "{\"sensorType\":\"UNDER_SCREEN_SENSOR\",\"udSensorCenterXInThousandth\":%d,"
             "\"udSensorCenterYInThousandth\":%d,\"udSensorRadiusInPx\":%d,"
             "\"udSensorInTouchLocation\":\"%s\"}",
             DIJUN_FP_SENSOR_CENTER_X_PERMIL, y_permil, DIJUN_FP_PHYS_SENSOR_RADIUS_PX, touch_loc);

    b->long_press_threshold_ms   = cfg->long_press_ms ? cfg->long_press_ms : DIJUN_FP_LONG_PRESS_DEFAULT_MS;
    b->post_enroll_settle_ms     = cfg->post_enroll_settle_ms ? cfg->post_enroll_settle_ms : 220u;
    b->post_enroll_max_wait_ms   = cfg->post_enroll_max_wait_ms ? cfg->post_enroll_max_wait_ms : 800u;
    b->auth_workmode_wd_explicit    = (cfg->auth_workmode_watchdog_ms > 0u);
    b->auth_workmode_watchdog_ms    = b->auth_workmode_wd_explicit ? cfg->auth_workmode_watchdog_ms : 600u;
    b->auth_workmode_cur_timeout_ms = b->auth_workmode_watchdog_ms;
    b->reprobe_cooldown_ms       = 2000u;
    const char *rp_env = getenv("DIJUN_FP_REPROBE_COOLDOWN_MS");
    if (rp_env && rp_env[0]) {
        unsigned long rp_v = strtoul(rp_env, NULL, 10);
        if (rp_v >= 10UL && rp_v <= 60000UL) {
            b->reprobe_cooldown_ms = (uint32_t)rp_v;
        }
    }
    b->next_fp_tid     = 0x4758555300000001ULL;
    b->remain_attempts = 5;
    b->screen_state    = 1;
    snprintf(b->last_enroll_progress, sizeof(b->last_enroll_progress), "%s", DIJUN_FP_ENROLL_PROGRESS_IDLE_JSON);

    snprintf(b->mpay_state_dir, sizeof(b->mpay_state_dir), "%s",
             (cfg->mpay_state_dir && cfg->mpay_state_dir[0])
                 ? cfg->mpay_state_dir : DIJUN_MPAY_DEFAULT_STATE_DIR);
    snprintf(b->mpay_pin_state_dir, sizeof(b->mpay_pin_state_dir), "%s",
             (cfg->mpay_pin_state_dir && cfg->mpay_pin_state_dir[0])
                 ? cfg->mpay_pin_state_dir : DIJUN_MPAY_DEFAULT_PIN_STATE_DIR);
    snprintf(b->mpay_host_ctl_sock, sizeof(b->mpay_host_ctl_sock), "%s",
             (cfg->mpay_host_ctl_sock && cfg->mpay_host_ctl_sock[0])
                 ? cfg->mpay_host_ctl_sock : DIJUN_MPAY_DEFAULT_HOST_CTL_SOCK);
    b->mpay_host_unlocked = false;
    b->mpay_host_fp_busy = false;
    b->mpay_allow_soter_zero_op_fallback = cfg->allow_soter_zero_op_fallback;
    b->mpay_state_synced = false;
    b->mpay_boot_id_published = false;
    b->mpay_last_screen_off_boot_ms = 0ULL;
    (void)mpay_read_kernel_boot_id(cfg->mpay_proc_boot_id_path, b->mpay_boot_id);

    pthread_mutex_lock(&b->mu);
    (void)sync_enroll_active_locked(b, false, false);
    mpay_ensure_boot_id_published_locked(b);
    /* P1-5: Load persisted screen-off timestamp from THIS boot BEFORE checking PIN unlock! */
    uint64_t persisted_off_ms = 0ULL;
    if (mpay_read_boot_ts(b->mpay_state_dir, "last_screen_off_ms", b->mpay_boot_id, &persisted_off_ms)) {
        b->mpay_last_screen_off_boot_ms = persisted_off_ms;
    }
    mpay_ensure_state_synced_locked(b);
    mpay_refresh_pin_unlock_locked(b);
    if (!load_state_locked(b)) {
        (void)dijun_fill_random(b->hmac_key, sizeof(b->hmac_key));
        (void)dijun_fill_random(b->pub_key, sizeof(b->pub_key));
        if (b->state_clean_or_loaded) {
            save_state_locked(b);
        } else {
            bridge_diag_log(b, "state_preserve_unclean_skip_save");
        }
    }
    (void)fp_poll_pin_unlock_reset_locked(b, NULL);
    pthread_mutex_unlock(&b->mu);

    probe_hardware_backends(b);
    return b;
}

int dijun_fp_bridge_start(struct dijun_fp_bridge *b)
{
    if (!b) {
        return -EINVAL;
    }
    if (pipe2(b->wake_pipe, O_NONBLOCK | O_CLOEXEC) != 0) {
        return -errno;
    }

    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        int err = -errno;
        close(b->wake_pipe[0]); close(b->wake_pipe[1]);
        b->wake_pipe[0] = b->wake_pipe[1] = -1;
        return err;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(b->sock_path) >= sizeof(addr.sun_path)) {
        close(fd);
        close(b->wake_pipe[0]); close(b->wake_pipe[1]);
        b->wake_pipe[0] = b->wake_pipe[1] = -1;
        return -ENAMETOOLONG;
    }
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", b->sock_path);
    unlink(b->sock_path);
    /* Align with dijun_sec_fp_bridge: atomic 0700 bind via mutex-serialized umask(0077),
     * lchown(0, fingerprint_auth_host=1115) when root, chmod(0660) (zero world access,
     * zero fchmod), inode/mode verification, then listen(). Real auth stays SO_PEERCRED. */
    pthread_mutex_lock(&g_fp_sock_umask_mu);
    mode_t old_um = umask(0077);
    int brc = bind(fd, (const struct sockaddr *)&addr, sizeof(addr));
    int berr = errno;
    (void)umask(old_um);
    pthread_mutex_unlock(&g_fp_sock_umask_mu);
    if (brc != 0) {
        close(fd);
        close(b->wake_pipe[0]); close(b->wake_pipe[1]);
        b->wake_pipe[0] = b->wake_pipe[1] = -1;
        return -berr;
    }
    struct stat bst;
    if (lstat(b->sock_path, &bst) != 0 || !S_ISSOCK(bst.st_mode)) {
        close(fd);
        unlink(b->sock_path);
        close(b->wake_pipe[0]); close(b->wake_pipe[1]);
        b->wake_pipe[0] = b->wake_pipe[1] = -1;
        return -EPERM;
    }
    const ino_t bound_ino = bst.st_ino;
    if (geteuid() == 0) {
        if (lchown(b->sock_path, 0, (gid_t)DIJUN_UID_FP_AUTH_HOST) != 0) {
            bridge_diag_log(b, "sock_lchown_fail path=%s gid=%u errno=%d",
                            b->sock_path, (unsigned)DIJUN_UID_FP_AUTH_HOST, errno);
        }
    }
    errno = 0;
    if (((bst.st_mode & 0777) != 0660 && chmod(b->sock_path, 0660) != 0) ||
        lstat(b->sock_path, &bst) != 0 ||
        !S_ISSOCK(bst.st_mode) ||
        bst.st_ino != bound_ino ||
        (bst.st_mode & 0777) != 0660) {
        int err = errno ? -errno : -EPERM;
        close(fd);
        unlink(b->sock_path);
        close(b->wake_pipe[0]); close(b->wake_pipe[1]);
        b->wake_pipe[0] = b->wake_pipe[1] = -1;
        return err;
    }
    if (listen(fd, 32) != 0) {
        int err = -errno;
        close(fd);
        unlink(b->sock_path);
        close(b->wake_pipe[0]); close(b->wake_pipe[1]);
        b->wake_pipe[0] = b->wake_pipe[1] = -1;
        return err;
    }
    b->listen_fd = fd;
    b->bound_sock_ino = bound_ino;
    b->last_sock_perm_check_ms = mono_ms_now();

    if (b->early_preon_page == NULL) {
        b->early_preon_page = fp_bridge_open_early_preon_page();
    }

    pthread_mutex_lock(&b->mu);
    b->stop_flag = false;
    b->running   = true;
    b->hal_work_running = true;
    pthread_mutex_unlock(&b->mu);

    if (pthread_create(&b->hal_work_th, NULL, hal_worker_loop, b) != 0) {
        pthread_mutex_lock(&b->mu);
        b->hal_work_running = false;
        b->running = false;
        pthread_mutex_unlock(&b->mu);
        close(b->listen_fd); b->listen_fd = -1;
        unlink(b->sock_path);
        close(b->wake_pipe[0]); close(b->wake_pipe[1]);
        b->wake_pipe[0] = b->wake_pipe[1] = -1;
        return -EAGAIN;
    }

    if (pthread_create(&b->loop_th, NULL, bridge_event_loop, b) != 0) {
        pthread_mutex_lock(&b->mu);
        b->stop_flag = true;
        b->running = false;
        pthread_cond_broadcast(&b->hal_work_cv);
        pthread_mutex_unlock(&b->mu);
        (void)pthread_join(b->hal_work_th, NULL);
        pthread_mutex_lock(&b->mu);
        b->hal_work_running = false;
        pthread_mutex_unlock(&b->mu);
        close(b->listen_fd); b->listen_fd = -1;
        unlink(b->sock_path);
        close(b->wake_pipe[0]); close(b->wake_pipe[1]);
        b->wake_pipe[0] = b->wake_pipe[1] = -1;
        return -EAGAIN;
    }
    return 0;
}

void dijun_fp_bridge_stop(struct dijun_fp_bridge *b)
{
    if (!b) return;
    pthread_t join_wd_th;
    bool has_wd_th = false;
    pthread_mutex_lock(&b->mu);
    bool was_running = b->running;
    b->running = false;
    bool join_hal_work = b->hal_work_running;
    b->hal_work_running = false;
    b->stop_flag = true;
    clear_active_op_locked(b);
    b->op_gen++;
    if (b->wd_th_exists) {
        join_wd_th = b->wd_th;
        b->wd_th_exists = false;
        has_wd_th = true;
    }
    pthread_cond_broadcast(&b->hal_work_cv);
    int wake_wr = b->wake_pipe[1];
    if (wake_wr >= 0) {
        uint8_t byte = 1u;
        ssize_t ignored = write(wake_wr, &byte, 1u);
        (void)ignored;
    }
    pthread_mutex_unlock(&b->mu);

    /* Join hal_work_th and wd_th before closing any client_fds so no worker emits onto a closed fd. */
    if (join_hal_work) {
        (void)pthread_join(b->hal_work_th, NULL);
    }
    if (has_wd_th) {
        (void)pthread_join(join_wd_th, NULL);
    }
    if (was_running) {
        (void)pthread_join(b->loop_th, NULL);
    }
    /* Re-check wd_th in case loop_th spawned one right before observing stop_flag. */
    has_wd_th = false;
    pthread_mutex_lock(&b->mu);
    if (b->wd_th_exists) {
        join_wd_th = b->wd_th;
        b->wd_th_exists = false;
        has_wd_th = true;
    }
    pthread_mutex_unlock(&b->mu);
    if (has_wd_th) {
        (void)pthread_join(join_wd_th, NULL);
    }

    pthread_mutex_lock(&b->mu);
    clear_active_op_locked(b);
    flush_dirty_state_sync_locked(b);
    int rfd = b->wake_pipe[0];
    int wfd = b->wake_pipe[1];
    b->wake_pipe[0] = -1;
    b->wake_pipe[1] = -1;
    int close_nl = b->pending_close_nl_fd;
    b->pending_close_nl_fd = -1;
    pthread_mutex_unlock(&b->mu);
    if (rfd >= 0) close(rfd);
    if (wfd >= 0) close(wfd);
    if (close_nl >= 0) close(close_nl);

    for (int i = 0; i < DIJUN_FP_MAX_CLIENTS; ++i) {
        if (b->client_fds[i] >= 0) {
            close(b->client_fds[i]);
            b->client_fds[i] = -1;
        }
    }
    if (b->listen_fd >= 0) {
        close(b->listen_fd);
        b->listen_fd = -1;
        unlink(b->sock_path);
    }
    drain_pending_cb_hal_cleanup(b);
}

void dijun_fp_bridge_destroy(struct dijun_fp_bridge *b)
{
    if (!b) return;
    dijun_fp_bridge_stop(b);
    pthread_mutex_lock(&b->mu);
    struct dijun_goodix_hal *stale_hal = b->hal;
    b->hal = NULL;
    b->hal_dispatched_op_gen = 0ULL;
    clear_pending_q_cancel_locked(b);
    while (b->hal_users > 0u) {
        pthread_cond_wait(&b->hal_drain_cv, &b->mu);
    }
    pthread_mutex_unlock(&b->mu);
    if (stale_hal) {
        dijun_goodix_hal_set_diag_cb(stale_hal, NULL, NULL);
        dijun_goodix_hal_close(stale_hal);
    }
    pthread_mutex_lock(&b->mu);
    flush_dirty_state_sync_locked(b);
    pthread_mutex_unlock(&b->mu);
    if (b->fp_dev_fd >= 0) { close(b->fp_dev_fd); b->fp_dev_fd = -1; }
    if (b->nl_fd >= 0) { close(b->nl_fd); b->nl_fd = -1; }
    if (b->pending_close_nl_fd >= 0) { close(b->pending_close_nl_fd); b->pending_close_nl_fd = -1; }
    if (b->early_preon_page != NULL) {
        dijun_fod_early_preon_close(b->early_preon_page);
        b->early_preon_page = NULL;
    }
    wipe_bytes(b->hal_q, sizeof(b->hal_q));
    wipe_bytes(b->hmac_key, sizeof(b->hmac_key));
    pthread_cond_destroy(&b->hal_work_cv);
    pthread_cond_destroy(&b->hal_drain_cv);
    pthread_mutex_destroy(&b->mpay_io_mu);
    pthread_mutex_destroy(&b->state_io_mu);
    pthread_mutex_destroy(&b->mu);
    free(b);
}

void dijun_fp_bridge_get_hat_key(struct dijun_fp_bridge *b, uint8_t out32[32])
{
    if (!b || !out32) return;
    pthread_mutex_lock(&b->mu);
    memcpy(out32, b->hmac_key, 32u);
    pthread_mutex_unlock(&b->mu);
}
