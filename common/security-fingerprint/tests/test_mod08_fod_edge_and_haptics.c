/* SPDX-License-Identifier: Apache-2.0
 * test_mod08_fod_edge_and_haptics.c - MOD08 WS-A Comprehensive C11 Host Test Suite
 *
 * Verified in 3 modes: Normal (-O2 -Wall -Wextra -Werror), ASan+UBSan+LSan, and TSan.
 * Covers:
 *   T1. SO_PEERCRED UID policy (uid=1000 denied, uid=1115 allowed) + opcode tier audit + live deny log
 *   T2. DTS 226x226 & ODM 208x228 boundaries, negative radius, INT32 overflow guards, normalize_to_phys_sensor
 *   T3. fp_mode.conf.default contract (sensor_radius_px=92, haptic_on_enroll_touch=0, fingerdown_delay_ms=20)
 *   T4. Persistent CS40L26A Bank-0 RAM effect lifecycle (zero immediate EVIOCRMFF, safe error/exit release)
 *   T5. haptic_on_enroll_touch=0/1 anti-double-vibration matrix
 *   T6. fingerdown_delay_ms=20 debounce state machine + optional --once-eof timestamped stream E2E
 *   T7. Live Sidecar Bridge tip=10005 (ENROLL_PROGRESS), enroll_active RAII file, hw_fid==0 Fail-Closed,
 *       UINT32_MAX remaining overflow guard, synthetic sample rejection, HAT69 validation
 *   T8. Static source hygiene guards (zero opendir("/proc"), zero /proc in fp bridge/goodix,
 *       zero Touch_Edge_Filter mode 6 write, zero fchmod/fchmodat, zero U+00B7)
 *   T9. Diag log permission 0644 (fod_touch_bridge.log) / 0640 (sec_bridge) under umask(0) + O_NOFOLLOW symlink rejection
 *   T10. Deterministic PID file security (atomic write, symlink/malformed/negative/overflow/reuse/dead-pid)
 *        & cgroup.procs bounded list parser
 *   T11. Multi-threaded concurrency stress (TSan clean) + strict fd_delta == 0 check
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_fp_proto.h"
#include "dijun_fp_sidecar_bridge.h"
#include "dijun_fp_sock_client.h"
#include "dijun_fp_mfp_ctl.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/input.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

struct dijun_fod_mode_conf {
    int32_t blind_unlock;
    int32_t low_bat_cutoff_pct;
    int32_t haptic_ms;
    int32_t haptic_on_enroll_touch;
    int32_t fingerdown_delay_ms;
    bool    has_fingerdown_delay;
};

struct dijun_fod_haptic_ctx {
    int     fd;
    int16_t effect_id;
    int32_t uploaded_ms;
    bool    uploaded;
};

struct dijun_fod_haptic_ops {
    void    *user_ctx;
    int    (*open_fn)(void *user_ctx);
    int    (*ioctl_sff_fn)(void *user_ctx, int fd, struct ff_effect *eff);
    int    (*ioctl_rmff_fn)(void *user_ctx, int fd, int16_t effect_id);
    ssize_t(*write_fn)(void *user_ctx, int fd, const struct input_event *ev, size_t len);
    int    (*close_fn)(void *user_ctx, int fd);
};

struct dijun_fod_debounce_state {
    bool     pending;
    uint64_t since_ms;
    int32_t  x;
    int32_t  y;
};

struct dijun_xm_touch_pkt {
    int8_t   touch_id;
    uint8_t  cmd;
    uint16_t mode;
    uint16_t data_len;
    int32_t  data_buf[256];
};

extern bool    dijun_fod_point_in_calibrated_zone(int32_t x, int32_t y, int32_t cx, int32_t cy, int32_t radius);
extern void    dijun_fod_normalize_to_phys_sensor(int32_t fod_cx, int32_t fod_cy, int32_t fod_ui_cy,
                                                  int32_t fod_radius, int32_t screen_h,
                                                  int32_t in_x, int32_t in_y, int32_t *out_x, int32_t *out_y);
extern int     dijun_fod_build_xiaomi_touch_pkt(bool enable, struct dijun_xm_touch_pkt *out_pkt);
extern int     dijun_fod_parse_mode_conf(const char *conf_path, struct dijun_fod_mode_conf *out_conf);
extern int32_t dijun_fod_should_trigger_haptic(int32_t brightness, bool active_op, bool enroll_op,
                                               int32_t haptic_ms, int32_t haptic_on_enroll_touch);
extern bool    dijun_fod_debounce_step(struct dijun_fod_debounce_state *db, bool any_in_fod,
                                       int32_t hit_x, int32_t hit_y, uint64_t now_ms, int32_t delay_ms,
                                       int32_t *out_x, int32_t *out_y);
extern int     dijun_fod_build_safe_cs40l26_effect(int32_t duration_ms, struct ff_effect *out_eff,
                                                   int16_t custom_data[2]);
extern void    dijun_fod_haptic_init(struct dijun_fod_haptic_ctx *ctx);
extern int     dijun_fod_haptic_trigger_with_ops(struct dijun_fod_haptic_ctx *ctx,
                                                 const struct dijun_fod_haptic_ops *ops, int32_t duration_ms);
extern void    dijun_fod_haptic_release_with_ops(struct dijun_fod_haptic_ctx *ctx,
                                                 const struct dijun_fod_haptic_ops *ops);
extern int     dijun_fod_write_diag_line(const char *diag_path, const char *msg);

extern bool        dijun_fp_uid_is_allowed(uint32_t uid, bool allow_self_uid, uint32_t self_uid);
extern const char *dijun_fp_opcode_tier(uint16_t opcode);
extern void        dijun_fp_bridge_test_set_enroll_timeout_ms(struct dijun_fp_bridge *b, uint64_t timeout_ms);

extern int dijun_goodix_hal_validate_hat69(const uint8_t hat69[69], uint64_t expected_challenge,
                                           const char **out_reason);
extern int dijun_goodix_hal_copy_enroll_diag(struct dijun_goodix_hal *h, char *out, size_t cap);

extern int   dijun_fp_parse_pid_text(const char *text, pid_t *out_pid);
extern int   dijun_fp_verify_pid_identity(pid_t pid, const char *expected_exact, const char *expected_base,
                                          const char *proc_root_override, bool skip_kill_check);
extern pid_t dijun_fp_read_verified_pidfile(const char *pid_path, const char *expected_exact,
                                            const char *expected_base, const char *proc_root_override,
                                            bool skip_kill_check);
extern int   dijun_fp_write_pidfile_atomic(const char *pid_path, pid_t pid, uid_t uid, gid_t gid,
                                           mode_t mode, const char *secon);
extern int   dijun_fp_read_cgroup_procs_list(const char *cg_procs_path, pid_t *out_pids,
                                             size_t cap, size_t *out_cnt);

static int g_checks_passed = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "[MOD08_WSA_FAIL] line=%d: %s\n", __LINE__, (msg)); \
        return 1; \
    } \
    g_checks_passed++; \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    while (readdir(d) != NULL) cnt++;
    closedir(d);
    return cnt - 3;
}

static int write_all_file(const char *path, const void *data, size_t len, mode_t mode)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0) return -errno;
    const uint8_t *p = (const uint8_t *)data;
    size_t off = 0u;
    while (off < len) {
        ssize_t w = write(fd, p + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            close(fd);
            return e;
        }
        off += (size_t)w;
    }
    close(fd);
    return 0;
}

static char *read_whole_file(const char *path, size_t *out_len)
{
    if (out_len) *out_len = 0u;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < 0 || st.st_size > 4 * 1024 * 1024) {
        close(fd);
        return NULL;
    }
    size_t cap = (size_t)st.st_size;
    char *buf = (char *)malloc(cap + 1u);
    if (!buf) {
        close(fd);
        return NULL;
    }
    size_t off = 0u;
    while (off < cap) {
        ssize_t r = read(fd, buf + off, cap - off);
        if (r < 0) {
            if (errno == EINTR) continue;
            free(buf);
            close(fd);
            return NULL;
        }
        if (r == 0) break;
        off += (size_t)r;
    }
    close(fd);
    buf[off] = '\0';
    if (out_len) *out_len = off;
    return buf;
}

static void clean_dir_recursive(const char *dir)
{
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char p[640];
        if (snprintf(p, sizeof(p), "%s/%s", dir, de->d_name) >= (int)sizeof(p)) continue;
        struct stat st;
        if (lstat(p, &st) == 0 && S_ISDIR(st.st_mode)) {
            clean_dir_recursive(p);
            (void)rmdir(p);
        } else {
            (void)unlink(p);
        }
    }
    closedir(d);
    (void)rmdir(dir);
}

static int connect_seqpacket(const char *sock_path)
{
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    if (snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", sock_path) >= (int)sizeof(sa.sun_path)) {
        close(fd);
        return -1;
    }
    if (connect(fd, (const struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

struct mock_hap {
    int open_cnt;
    int sff_cnt;
    int sff_update_cnt;
    int rmff_cnt;
    int write_cnt;
    int close_cnt;
    int next_fd;
    int16_t next_id;
    int16_t active_id;
    uint16_t last_type;
    uint16_t last_waveform;
    int16_t last_bank;
    int16_t last_index;
    uint16_t last_length;
    uint16_t last_mag;
    int fail_write_errno;
    int fail_sff_errno;
    bool fail_inplace_update;
};

static int mh_open(void *u)
{
    struct mock_hap *m = (struct mock_hap *)u;
    m->open_cnt++;
    return m->next_fd++;
}

static int mh_sff(void *u, int fd, struct ff_effect *eff)
{
    (void)fd;
    struct mock_hap *m = (struct mock_hap *)u;
    if (m->fail_sff_errno != 0) {
        errno = m->fail_sff_errno;
        return -1;
    }
    if (eff->id >= 0) {
        if (m->fail_inplace_update) {
            errno = EINVAL;
            return -1;
        }
        m->sff_update_cnt++;
    } else {
        eff->id = m->next_id++;
    }
    m->sff_cnt++;
    m->active_id     = eff->id;
    m->last_type     = eff->type;
    m->last_waveform = eff->u.periodic.waveform;
    m->last_length   = eff->replay.length;
    m->last_mag      = (uint16_t)eff->u.periodic.magnitude;
    if (eff->u.periodic.custom_data && eff->u.periodic.custom_len >= 2u) {
        m->last_bank  = eff->u.periodic.custom_data[0];
        m->last_index = eff->u.periodic.custom_data[1];
    }
    return 0;
}

static int mh_rmff(void *u, int fd, int16_t eid)
{
    (void)fd;
    struct mock_hap *m = (struct mock_hap *)u;
    m->rmff_cnt++;
    if (m->active_id == eid) {
        m->active_id = -1;
    }
    return 0;
}

static ssize_t mh_write(void *u, int fd, const struct input_event *ev, size_t len)
{
    (void)fd;
    struct mock_hap *m = (struct mock_hap *)u;
    if (m->fail_write_errno != 0) {
        errno = m->fail_write_errno;
        return -1;
    }
    if (ev->type == EV_FF && ev->value == 1 && (int16_t)ev->code == m->active_id) {
        m->write_cnt++;
    }
    return (ssize_t)len;
}

static int mh_close(void *u, int fd)
{
    (void)fd;
    struct mock_hap *m = (struct mock_hap *)u;
    m->close_cnt++;
    return 0;
}

struct mock_hal {
    pthread_mutex_t mu;
    dijun_goodix_hal_evt_cb cb;
    void *cb_ctx;
    int enroll_mode;
    uint32_t next_fid;
    atomic_int ptr_down_cnt;
    atomic_int ptr_up_cnt;
    atomic_int cancel_cnt;
    atomic_int revoke_cnt;
    int mint_fail_rc;
    bool mint_bad_chal;
};

static int mhal_open(void *u, dijun_goodix_hal_evt_cb cb, void *cctx)
{
    struct mock_hal *m = (struct mock_hal *)u;
    pthread_mutex_lock(&m->mu);
    m->cb = cb;
    m->cb_ctx = cctx;
    pthread_mutex_unlock(&m->mu);
    return 0;
}

static void mhal_close(void *u) { (void)u; }
static bool mhal_alive(void *u) { (void)u; return true; }
static int  mhal_cancel(void *u) { struct mock_hal *m = (struct mock_hal *)u; atomic_fetch_add(&m->cancel_cnt, 1); return 0; }
static int  mhal_revoke(void *u, uint64_t c) { (void)c; struct mock_hal *m = (struct mock_hal *)u; atomic_fetch_add(&m->revoke_cnt, 1); return 0; }
static int  mhal_ptr_down(void *u, int32_t x, int32_t y, uint32_t mi, uint32_t ma)
{
    (void)x; (void)y; (void)mi; (void)ma;
    struct mock_hal *m = (struct mock_hal *)u;
    atomic_fetch_add(&m->ptr_down_cnt, 1);
    return 0;
}
static int mhal_ptr_up(void *u)
{
    struct mock_hal *m = (struct mock_hal *)u;
    atomic_fetch_add(&m->ptr_up_cnt, 1);
    return 0;
}
static int mhal_mint_hat(void *u, uint64_t chal, uint8_t out69[69])
{
    struct mock_hal *m = (struct mock_hal *)u;
    pthread_mutex_lock(&m->mu);
    int frc = m->mint_fail_rc;
    bool bad_ch = m->mint_bad_chal;
    pthread_mutex_unlock(&m->mu);
    if (frc != 0) {
        return frc;
    }
    memset(out69, 0, 69u);
    out69[0] = 0u;
    uint64_t wire_chal = bad_ch ? (chal ^ 0x55ULL) : chal;
    memcpy(out69 + 1u, &wire_chal, 8u);
    memset(out69 + 37u, 0x5Au, 32u);
    return 0;
}

static int mhal_enroll(void *u, const uint8_t hat69[69], uint32_t gid, uint32_t to)
{
    (void)hat69; (void)gid; (void)to;
    struct mock_hal *m = (struct mock_hal *)u;
    pthread_mutex_lock(&m->mu);
    dijun_goodix_hal_evt_cb cb = m->cb;
    void *cctx = m->cb_ctx;
    int mode = m->enroll_mode;
    uint32_t fid_use = m->next_fid ? m->next_fid++ : 777u;
    pthread_mutex_unlock(&m->mu);
    if (mode == 4) {
        return -EIO;
    }
    if (!cb || mode == 2) {
        return 0;
    }
    if (mode == 0) {
        for (int r = 3; r >= 0; --r) {
            struct dijun_goodix_hal_evt ev;
            memset(&ev, 0, sizeof(ev));
            ev.type = DIJUN_GHAL_EVT_ENROLL_PROGRESS;
            ev.hw_fid = (r == 0) ? 777u : 0u;
            ev.remaining = (uint32_t)r;
            cb(cctx, &ev);
        }
    } else if (mode == 1) {
        struct dijun_goodix_hal_evt ev;
        memset(&ev, 0, sizeof(ev));
        ev.type = DIJUN_GHAL_EVT_ENROLL_PROGRESS;
        ev.hw_fid = 0u;
        ev.remaining = 1u;
        cb(cctx, &ev);
        ev.remaining = 0u;
        ev.hw_fid = 0u;
        cb(cctx, &ev);
    } else if (mode == 3) {
        struct dijun_goodix_hal_evt ev;
        memset(&ev, 0, sizeof(ev));
        ev.type = DIJUN_GHAL_EVT_ENROLL_PROGRESS;
        ev.hw_fid = 0u;
        ev.remaining = UINT32_MAX;
        cb(cctx, &ev);
    } else if (mode == 5) {
        /* 101-step enroll dropping to remaining=1 -> rem_pct must clamp to >=1 (never 100%) */
        struct dijun_goodix_hal_evt ev;
        memset(&ev, 0, sizeof(ev));
        ev.type = DIJUN_GHAL_EVT_ENROLL_PROGRESS;
        ev.remaining = 100u;
        cb(cctx, &ev);
        ev.remaining = 1u;
        cb(cctx, &ev);
    } else if (mode == 6) {
        /* Immediate single-step terminal completion with unique hw_fid for slots_full testing */
        struct dijun_goodix_hal_evt ev;
        memset(&ev, 0, sizeof(ev));
        ev.type = DIJUN_GHAL_EVT_ENROLL_PROGRESS;
        ev.hw_fid = fid_use;
        ev.remaining = 0u;
        cb(cctx, &ev);
    }
    return 0;
}

static int test_t1_peercred_and_tiers(const char *td)
{
    CHECK(!dijun_fp_uid_is_allowed(1000u, false, 1000u), "uid=1000 (system) strictly rejected");
    CHECK(!dijun_fp_uid_is_allowed(2000u, false, 2000u), "uid=2000 (shell) strictly rejected");
    CHECK(!dijun_fp_uid_is_allowed(9999u, false, 1000u), "uid=9999 rejected");
    CHECK(!dijun_fp_uid_is_allowed(10000u, false, 1000u), "uid=10000 app rejected");
    CHECK(!dijun_fp_uid_is_allowed(UINT32_MAX, false, 1000u), "uid=UINT32_MAX rejected");

    CHECK(dijun_fp_uid_is_allowed(0u, false, 1000u), "uid=0 (root) allowed");
    CHECK(dijun_fp_uid_is_allowed(1088u, false, 1000u), "uid=1088 (useriam) allowed");
    CHECK(dijun_fp_uid_is_allowed(1112u, false, 1000u), "uid=1112 (user_auth_host) allowed");
    CHECK(dijun_fp_uid_is_allowed(1113u, false, 1000u), "uid=1113 (pin_auth_host) allowed");
    CHECK(dijun_fp_uid_is_allowed(1115u, false, 1000u), "uid=1115 (fingerprint_auth_host) allowed");
    CHECK(dijun_fp_uid_is_allowed(3510u, false, 1000u), "uid=3510 (huks_service) allowed");
    CHECK(dijun_fp_uid_is_allowed(1000u, true, 1000u), "allow_self_uid allows host test self uid");
    CHECK(!dijun_fp_uid_is_allowed(1001u, true, 1000u), "allow_self_uid rejects other uid");

    CHECK(strcmp(dijun_fp_opcode_tier(DIJUN_FP_OP_TOUCH_EVENT), "touch_telemetry") == 0, "TOUCH_EVENT tier");
    CHECK(strcmp(dijun_fp_opcode_tier(DIJUN_FP_OP_GET_HW_STATUS), "touch_telemetry") == 0, "GET_HW_STATUS tier");
    CHECK(strcmp(dijun_fp_opcode_tier(DIJUN_FP_OP_GET_PROPERTY), "state_query") == 0, "GET_PROPERTY tier");
    CHECK(strcmp(dijun_fp_opcode_tier(DIJUN_FP_OP_ENROLL_START), "biometric_priv") == 0, "ENROLL_START tier");
    CHECK(strcmp(dijun_fp_opcode_tier(DIJUN_FP_OP_AUTHENTICATE), "biometric_priv") == 0, "AUTHENTICATE tier");
    CHECK(strcmp(dijun_fp_opcode_tier(DIJUN_FP_OP_DELETE), "biometric_priv") == 0, "DELETE tier");
    CHECK(strcmp(dijun_fp_opcode_tier(0x9999u), "unknown") == 0, "unknown opcode tier");

    uint32_t my_uid = (uint32_t)geteuid();
    if (!dijun_fp_uid_is_allowed(my_uid, false, my_uid)) {
        char sdir[512], spath[576], dlog[576];
        snprintf(sdir, sizeof(sdir), "%s/deny_state", td);
        CHECK(mkdir(sdir, 0700) == 0, "mkdir deny_state");
        struct dijun_fp_bridge_cfg cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.sock_dir = td;
        cfg.sock_name = "fp_deny.v1";
        cfg.state_dir = sdir;
        cfg.allow_self_uid = false;
        struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
        CHECK(br != NULL && dijun_fp_bridge_start(br) == 0, "start deny bridge");
        snprintf(spath, sizeof(spath), "%s/fp_deny.v1", td);
        int cfd = connect_seqpacket(spath);
        CHECK(cfd >= 0, "connect deny socket");
        struct dijun_fp_touch_req tr;
        memset(&tr, 0, sizeof(tr));
        tr.is_down = 1u;
        (void)dijun_fp_sock_send(cfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                                 DIJUN_FP_OP_TOUCH_EVENT, 7u, &tr, (uint32_t)sizeof(tr));
        struct dijun_sc_hdr rh;
        memset(&rh, 0, sizeof(rh));
        int rrc = dijun_fp_sock_recv(cfd, &rh, NULL, 0u, 300);
        close(cfd);
        CHECK(rrc != 0, "unauthorized peer rejected on recv");

        usleep(40000);
        dijun_fp_bridge_stop(br);
        dijun_fp_bridge_destroy(br);

        snprintf(dlog, sizeof(dlog), "%s/fp_sidecar_diag.log", sdir);
        char *txt = read_whole_file(dlog, NULL);
        CHECK(txt != NULL, "deny diag log created");
        char uid_needle[64];
        snprintf(uid_needle, sizeof(uid_needle), "peer_uid=%u", my_uid);
        CHECK(strstr(txt, "peer_cred_denied") != NULL, "diag contains peer_cred_denied");
        CHECK(strstr(txt, uid_needle) != NULL, "diag contains exact peer_uid");
        if (my_uid == 1000u) {
            CHECK(strstr(txt, "expected_uid=1115") != NULL, "diag hints expected_uid=1115 for uid=1000");
        }
        free(txt);
    }
    return 0;
}

static int test_t2_geometry_and_normalize(void)
{
    CHECK(dijun_fod_point_in_calibrated_zone(607, 2389, 720, 2502, 92), "DTS TL in");
    CHECK(dijun_fod_point_in_calibrated_zone(833, 2389, 720, 2502, 92), "DTS TR in");
    CHECK(dijun_fod_point_in_calibrated_zone(607, 2615, 720, 2502, 92), "DTS BL in");
    CHECK(dijun_fod_point_in_calibrated_zone(833, 2615, 720, 2502, 92), "DTS BR in");
    CHECK(!dijun_fod_point_in_calibrated_zone(606, 2502, 720, 2502, 92), "DTS left-1 out");
    CHECK(!dijun_fod_point_in_calibrated_zone(834, 2502, 720, 2502, 92), "DTS right+1 out");
    CHECK(!dijun_fod_point_in_calibrated_zone(607, 2388, 720, 2502, 92), "DTS TL y-1 out");
    CHECK(!dijun_fod_point_in_calibrated_zone(833, 2616, 720, 2502, 92), "DTS BR y+1 out");

    CHECK(dijun_fod_point_in_calibrated_zone(616, 2388, 720, 2502, 92), "ODM TL in");
    CHECK(dijun_fod_point_in_calibrated_zone(824, 2388, 720, 2502, 92), "ODM TR in");
    CHECK(dijun_fod_point_in_calibrated_zone(616, 2616, 720, 2502, 92), "ODM BL in");
    CHECK(dijun_fod_point_in_calibrated_zone(824, 2616, 720, 2502, 92), "ODM BR in");
    CHECK(!dijun_fod_point_in_calibrated_zone(720, 2387, 720, 2502, 92), "ODM top-1 out");
    CHECK(!dijun_fod_point_in_calibrated_zone(720, 2617, 720, 2502, 92), "ODM bottom+1 out");
    CHECK(!dijun_fod_point_in_calibrated_zone(615, 2388, 720, 2502, 92), "ODM TL x-1 out");
    CHECK(!dijun_fod_point_in_calibrated_zone(825, 2616, 720, 2502, 92), "ODM BR x+1 out");

    CHECK(!dijun_fod_point_in_calibrated_zone(720, 2848, 720, 2502, 92), "stale y=2848 rejected");
    CHECK(!dijun_fod_point_in_calibrated_zone(720, 2502, 720, 2502, -92), "negative radius rejected");
    CHECK(!dijun_fod_point_in_calibrated_zone(720, 2502, 720, 2502, INT32_MIN), "INT32_MIN radius rejected");
    CHECK(!dijun_fod_point_in_calibrated_zone(INT32_MIN, INT32_MAX, 720, 2502, 92), "INT32 extreme coords safe");
    CHECK(!dijun_fod_point_in_calibrated_zone(INT32_MAX, INT32_MIN, 720, 2502, INT32_MAX), "huge radius extreme safe");

    int32_t ox = 0, oy = 0;
    dijun_fod_normalize_to_phys_sensor(720, 2502, 2346, 92, 3200, 607, 2389, &ox, &oy);
    CHECK(ox == 607 && oy == 2389, "DTS corner NOT shifted when fod_ui_cy set");
    dijun_fod_normalize_to_phys_sensor(720, 2502, 2346, 92, 3200, 616, 2388, &ox, &oy);
    CHECK(ox == 616 && oy == 2388, "ODM corner NOT shifted when fod_ui_cy set");
    dijun_fod_normalize_to_phys_sensor(720, 2502, 2346, 92, 3200, 720, 2346, &ox, &oy);
    CHECK(ox == 720 && oy == 2502, "UI center maps to phys center");
    dijun_fod_normalize_to_phys_sensor(720, 2502, 2346, 92, 3200, 720, INT32_MAX, &ox, &oy);
    CHECK(oy == 3199, "overflow Y clamped to screen_h - 1");

    struct dijun_xm_touch_pkt pkt;
    CHECK(dijun_fod_build_xiaomi_touch_pkt(true, &pkt) == 0 && pkt.mode == 10u && pkt.data_buf[0] == 1,
          "xiaomi_touch mode=10 enable=1");
    CHECK(dijun_fod_build_xiaomi_touch_pkt(false, &pkt) == 0 && pkt.mode == 10u && pkt.data_buf[0] == 0,
          "xiaomi_touch mode=10 enable=0");
    return 0;
}

static int test_t3_mode_conf_contract(const char *td, const char *src_root)
{
    char conf_default[640];
    snprintf(conf_default, sizeof(conf_default), "%s/fingerprint-vdi/fp_mode.conf.default", src_root);
    char *raw = read_whole_file(conf_default, NULL);
    CHECK(raw != NULL, "read fp_mode.conf.default");
    CHECK(strstr(raw, "sensor_radius_px=92") != NULL, "fp_mode.conf.default keeps sensor_radius_px=92");
    CHECK(strstr(raw, "sensor_center_x_px=720") != NULL, "cx=720");
    CHECK(strstr(raw, "sensor_center_y_px=2502") != NULL, "cy=2502");
    CHECK(strstr(raw, "sensor_center_x_permil=500") != NULL, "cx_permil=500");
    CHECK(strstr(raw, "sensor_center_y_permil=782") != NULL, "cy_permil=782");
    CHECK(strstr(raw, "oled_hbm_spot=0") != NULL, "oled_hbm_spot=0");
    CHECK(strstr(raw, "haptic_on_enroll_touch=0") != NULL, "haptic_on_enroll_touch=0 present");
    CHECK(strstr(raw, "fingerdown_delay_ms=20") != NULL, "fingerdown_delay_ms=20 present");
    free(raw);

    struct dijun_fod_mode_conf mc;
    CHECK(dijun_fod_parse_mode_conf(conf_default, &mc) == 0, "parse fp_mode.conf.default");
    CHECK(mc.blind_unlock == 1 && mc.low_bat_cutoff_pct == 15 && mc.haptic_ms == 12 &&
          mc.haptic_on_enroll_touch == 0 && mc.fingerdown_delay_ms == 20 && mc.has_fingerdown_delay,
          "parsed default values match contract");

    char bad_conf[512];
    snprintf(bad_conf, sizeof(bad_conf), "%s/bad_mode.conf", td);
    const char *bad_txt =
        "haptic_on_enroll_touch=1\n"
        "fingerdown_delay_ms=-5\n"
        "haptic_ms=999\n"
        "low_bat_cutoff_pct=0\n";
    CHECK(write_all_file(bad_conf, bad_txt, strlen(bad_txt), 0640) == 0, "write bad_conf");
    CHECK(dijun_fod_parse_mode_conf(bad_conf, &mc) == 0, "parse bad_conf");
    CHECK(mc.haptic_on_enroll_touch == 1, "haptic_on_enroll_touch=1 parsed");
    CHECK(mc.fingerdown_delay_ms == 20 && !mc.has_fingerdown_delay, "negative delay rejected -> default 20");
    CHECK(mc.haptic_ms == 12, "huge haptic_ms rejected -> default 12");
    CHECK(mc.low_bat_cutoff_pct == 15, "zero cutoff rejected -> default 15");

    const char *garb_txt = "fingerdown_delay_ms=15abc\nhaptic_on_enroll_touch=1xyz\n";
    CHECK(write_all_file(bad_conf, garb_txt, strlen(garb_txt), 0640) == 0, "write garb_txt");
    CHECK(dijun_fod_parse_mode_conf(bad_conf, &mc) == 0, "parse garb_txt");
    CHECK(mc.fingerdown_delay_ms == 20 && mc.haptic_on_enroll_touch == 0, "trailing garbage rejected");

    /* Out-of-range haptic_on_enroll_touch (-1 / 2) rejected -> safe default 0 */
    const char *oor_txt = "haptic_on_enroll_touch=-1\n";
    CHECK(write_all_file(bad_conf, oor_txt, strlen(oor_txt), 0640) == 0, "write neg enroll haptic");
    CHECK(dijun_fod_parse_mode_conf(bad_conf, &mc) == 0 && mc.haptic_on_enroll_touch == 0,
          "negative haptic_on_enroll_touch rejected");
    oor_txt = "haptic_on_enroll_touch=2\n";
    CHECK(write_all_file(bad_conf, oor_txt, strlen(oor_txt), 0640) == 0, "write 2 enroll haptic");
    CHECK(dijun_fod_parse_mode_conf(bad_conf, &mc) == 0 && mc.haptic_on_enroll_touch == 0,
          "haptic_on_enroll_touch=2 rejected");

    /* >2048B commented config parses tail keys without truncation; embedded NUL rejected */
    char long_conf[2600];
    size_t lpos = 0u;
    while (lpos < 2200u) {
        int wn = snprintf(long_conf + lpos, sizeof(long_conf) - lpos, "# padding comment line\n");
        if (wn <= 0) break;
        lpos += (size_t)wn;
    }
    lpos += (size_t)snprintf(long_conf + lpos, sizeof(long_conf) - lpos,
                             "haptic_on_enroll_touch=1\nfingerdown_delay_ms=35\n");
    CHECK(write_all_file(bad_conf, long_conf, lpos, 0640) == 0, "write >2048B conf");
    CHECK(dijun_fod_parse_mode_conf(bad_conf, &mc) == 0 &&
          mc.haptic_on_enroll_touch == 1 && mc.fingerdown_delay_ms == 35,
          ">2048B conf tail keys parsed");
    const char nul_conf[] = "haptic_ms=10\n\0fingerdown_delay_ms=5\n";
    CHECK(write_all_file(bad_conf, nul_conf, sizeof(nul_conf) - 1u, 0640) == 0, "write NUL conf");
    CHECK(dijun_fod_parse_mode_conf(bad_conf, &mc) == -EINVAL, "embedded NUL conf rejected");

    char fifo_conf[512];
    snprintf(fifo_conf, sizeof(fifo_conf), "%s/fifo_mode.conf", td);
    CHECK(mkfifo(fifo_conf, 0600) == 0, "mkfifo conf");
    CHECK(dijun_fod_parse_mode_conf(fifo_conf, &mc) == -EINVAL, "FIFO conf rejected without blocking");

    char sym_conf[512];
    snprintf(sym_conf, sizeof(sym_conf), "%s/sym_mode.conf", td);
    CHECK(symlink(conf_default, sym_conf) == 0, "symlink conf");
    CHECK(dijun_fod_parse_mode_conf(sym_conf, &mc) == -ELOOP, "symlink conf rejected with -ELOOP");

    char seeded[512];
    snprintf(seeded, sizeof(seeded), "%s/seeded_fp_mode.conf", td);
    CHECK(dijun_fp_seed_mode_conf(seeded) == 0, "seed mode conf");
    char *stxt = read_whole_file(seeded, NULL);
    CHECK(stxt != NULL && strstr(stxt, "sensor_radius_px=92") != NULL &&
          strstr(stxt, "haptic_on_enroll_touch=0") != NULL &&
          strstr(stxt, "fingerdown_delay_ms=20") != NULL,
          "seeded conf has radius=92 + new keys");
    free(stxt);
    return 0;
}

static int test_t4_persistent_haptic_lifecycle(void)
{
    struct mock_hap mh;
    memset(&mh, 0, sizeof(mh));
    mh.next_fd = 10;
    mh.next_id = 3;
    mh.active_id = -1;

    struct dijun_fod_haptic_ops ops = {
        .user_ctx = &mh,
        .open_fn = mh_open,
        .ioctl_sff_fn = mh_sff,
        .ioctl_rmff_fn = mh_rmff,
        .write_fn = mh_write,
        .close_fn = mh_close,
    };
    struct dijun_fod_haptic_ctx ctx;
    dijun_fod_haptic_init(&ctx);

    for (int i = 0; i < 5; ++i) {
        CHECK(dijun_fod_haptic_trigger_with_ops(&ctx, &ops, 12) == 0, "persistent trigger ok");
    }
    CHECK(mh.open_cnt == 1, "evdev opened once and kept persistent");
    CHECK(mh.sff_cnt == 1, "EVIOCSFF uploaded once");
    CHECK(mh.write_cnt == 5, "EV_FF play written 5 times");
    CHECK(mh.rmff_cnt == 0, "ZERO immediate EVIOCRMFF after play");
    CHECK(mh.close_cnt == 0, "ZERO premature close");
    CHECK(mh.last_type == FF_PERIODIC && mh.last_waveform == FF_CUSTOM &&
          mh.last_bank == 0 && mh.last_index == 5 && mh.last_length == 12 &&
          mh.last_mag <= 0x4000u,
          "Bank-0 RAM[5] FF_PERIODIC/FF_CUSTOM contract");

    CHECK(dijun_fod_haptic_trigger_with_ops(&ctx, &ops, 18) == 0, "in-place duration update ok");
    CHECK(mh.sff_update_cnt == 1 && mh.rmff_cnt == 0 && mh.last_length == 18, "in-place update no rmff");

    /* In-place update EINVAL falls back cleanly to rmff + fresh id=-1 upload */
    mh.fail_inplace_update = true;
    CHECK(dijun_fod_haptic_trigger_with_ops(&ctx, &ops, 15) == 0, "in-place EINVAL fallback upload ok");
    CHECK(mh.rmff_cnt == 1 && mh.last_length == 15 && ctx.uploaded && ctx.fd >= 0, "fallback recreated effect");
    mh.fail_inplace_update = false;

    /* In-place update EBADF MUST NOT call rmff or close on bad fd */
    int rmff_before_ebadf = mh.rmff_cnt;
    int close_before_ebadf = mh.close_cnt;
    mh.fail_sff_errno = EBADF;
    CHECK(dijun_fod_haptic_trigger_with_ops(&ctx, &ops, 20) == -EBADF, "EBADF propagated");
    CHECK(mh.rmff_cnt == rmff_before_ebadf && mh.close_cnt == close_before_ebadf &&
          ctx.fd == -1 && !ctx.uploaded, "EBADF does not call rmff/close on invalid fd");
    mh.fail_sff_errno = 0;
    CHECK(dijun_fod_haptic_trigger_with_ops(&ctx, &ops, 18) == 0, "reopen after EBADF ok");
    int open_after_ebadf = mh.open_cnt;
    int rmff_after_ebadf = mh.rmff_cnt;
    int close_after_ebadf = mh.close_cnt;

    mh.fail_write_errno = EAGAIN;
    CHECK(dijun_fod_haptic_trigger_with_ops(&ctx, &ops, 18) == -EAGAIN, "EAGAIN propagated");
    CHECK(mh.rmff_cnt == rmff_after_ebadf && mh.close_cnt == close_after_ebadf &&
          ctx.uploaded && ctx.fd >= 0, "EAGAIN keeps persistent handle");

    mh.fail_write_errno = ENODEV;
    CHECK(dijun_fod_haptic_trigger_with_ops(&ctx, &ops, 18) == -ENODEV, "ENODEV propagated");
    CHECK(mh.rmff_cnt == rmff_after_ebadf + 1 && mh.close_cnt == close_after_ebadf + 1 &&
          !ctx.uploaded && ctx.fd == -1, "ENODEV releases handle");

    mh.fail_write_errno = 0;
    CHECK(dijun_fod_haptic_trigger_with_ops(&ctx, &ops, 12) == 0, "auto-reconnect after ENODEV");
    CHECK(mh.open_cnt == open_after_ebadf + 1 && mh.rmff_cnt == rmff_after_ebadf + 1 && ctx.uploaded,
          "reopened and persistent again");

    dijun_fod_haptic_release_with_ops(&ctx, &ops);
    CHECK(mh.rmff_cnt == rmff_after_ebadf + 2 && mh.close_cnt == close_after_ebadf + 2 &&
          ctx.fd == -1 && !ctx.uploaded, "exit release clean");
    dijun_fod_haptic_release_with_ops(&ctx, &ops);
    CHECK(mh.rmff_cnt == rmff_after_ebadf + 2 && mh.close_cnt == close_after_ebadf + 2,
          "double release idempotent");
    return 0;
}

static int test_t5_haptic_dedup_matrix(void)
{
    CHECK(dijun_fod_should_trigger_haptic(0, false, false, 12, 0) == 12, "screen-off blind haptic ON");
    CHECK(dijun_fod_should_trigger_haptic(0, true, true, 12, 0) == 12, "screen-off haptic ignores enroll switch");
    CHECK(dijun_fod_should_trigger_haptic(512, false, false, 12, 1) == 0, "screen-on idle no haptic");
    CHECK(dijun_fod_should_trigger_haptic(512, true, true, 12, 0) == 0, "screen-on enroll dedup when switch=0");
    CHECK(dijun_fod_should_trigger_haptic(512, true, true, 12, 1) == 12, "screen-on enroll haptic when switch=1");
    CHECK(dijun_fod_should_trigger_haptic(512, true, false, 12, 0) == 12, "screen-on auth haptic ON");
    CHECK(dijun_fod_should_trigger_haptic(0, true, false, 0, 1) == 0, "haptic_ms=0 disables haptic");
    CHECK(dijun_fod_should_trigger_haptic(512, true, false, -5, 1) == 0, "negative haptic_ms disables");
    return 0;
}

static int test_t6_debounce_and_e2e(const char *td, const char *fod_bin)
{
    struct dijun_fod_debounce_state db;
    memset(&db, 0, sizeof(db));
    int32_t ox = 0, oy = 0;

    CHECK(!dijun_fod_debounce_step(&db, true, 720, 2502, 1000ULL, 20, &ox, &oy), "t=0ms armed");
    CHECK(!dijun_fod_debounce_step(&db, true, 721, 2501, 1010ULL, 20, &ox, &oy), "t=10ms wait");
    CHECK(!dijun_fod_debounce_step(&db, true, 722, 2500, 1019ULL, 20, &ox, &oy), "t=19ms wait");
    CHECK(dijun_fod_debounce_step(&db, true, 723, 2502, 1020ULL, 20, &ox, &oy), "t=20ms fires");
    CHECK(ox == 723 && oy == 2502 && !db.pending, "latest coords emitted");

    CHECK(!dijun_fod_debounce_step(&db, true, 720, 2502, 2000ULL, 20, &ox, &oy), "brush arm");
    CHECK(!dijun_fod_debounce_step(&db, true, 720, 2502, 2015ULL, 20, &ox, &oy), "brush 15ms");
    CHECK(!dijun_fod_debounce_step(&db, false, 0, 0, 2016ULL, 20, &ox, &oy), "brush canceled");
    CHECK(!db.pending, "pending cleared");

    CHECK(!dijun_fod_debounce_step(&db, true, 720, 2502, 5000ULL, 20, &ox, &oy), "arm at 5000");
    CHECK(!dijun_fod_debounce_step(&db, true, 720, 2502, 4000ULL, 20, &ox, &oy), "re-anchor at 4000");
    CHECK(!dijun_fod_debounce_step(&db, true, 720, 2502, 4019ULL, 20, &ox, &oy), "4019 still waits");
    CHECK(dijun_fod_debounce_step(&db, true, 720, 2502, 4020ULL, 20, &ox, &oy), "4020 fires");

    CHECK(dijun_fod_debounce_step(&db, true, 700, 2490, 6000ULL, 0, &ox, &oy), "delay=0 immediate");

    if (fod_bin && fod_bin[0] && access(fod_bin, X_OK) == 0) {
        char sdir[512], conf_p[512], bat_p[512], bri_p[512], xm_p[512], ev_p[512], diag_p[512];
        snprintf(sdir, sizeof(sdir), "%s/fod_e2e_state", td);
        CHECK(mkdir(sdir, 0700) == 0, "mkdir fod_e2e_state");
        snprintf(conf_p, sizeof(conf_p), "%s/e2e_mode.conf", td);
        snprintf(bat_p, sizeof(bat_p), "%s/e2e_bat", td);
        snprintf(bri_p, sizeof(bri_p), "%s/e2e_bri", td);
        snprintf(xm_p, sizeof(xm_p), "%s/e2e_xm", td);
        snprintf(ev_p, sizeof(ev_p), "%s/e2e_ev.bin", td);
        snprintf(diag_p, sizeof(diag_p), "%s/e2e_fod_diag.log", td);

        const char *ct = "blind_unlock=1\nlow_bat_cutoff_pct=15\nhaptic_ms=12\nhaptic_on_enroll_touch=0\nfingerdown_delay_ms=20\n";
        CHECK(write_all_file(conf_p, ct, strlen(ct), 0640) == 0, "write e2e conf");
        CHECK(write_all_file(bat_p, "80\n", 3u, 0640) == 0, "write e2e bat");
        CHECK(write_all_file(bri_p, "512\n", 4u, 0640) == 0, "write e2e bri");
        CHECK(write_all_file(xm_p, "Touch_Fod_Enable=-1\n", 20u, 0640) == 0, "write e2e xm");

        struct mock_hal mh;
        memset(&mh, 0, sizeof(mh));
        pthread_mutex_init(&mh.mu, NULL);
        mh.enroll_mode = 2;
        struct dijun_goodix_hal_test_ops tops;
        memset(&tops, 0, sizeof(tops));
        tops.driver_ctx = &mh;
        tops.simulated_ready_mask = DIJUN_FP_HW_READY_MFP_AIDL;
        tops.simulated_mfp_pid = 4567;
        tops.open_hal = mhal_open;
        tops.close_hal = mhal_close;
        tops.enroll = mhal_enroll;
        tops.cancel = mhal_cancel;
        tops.pointer_down = mhal_ptr_down;
        tops.pointer_up = mhal_ptr_up;
        tops.is_alive = mhal_alive;

        struct dijun_fp_bridge_cfg bcfg;
        memset(&bcfg, 0, sizeof(bcfg));
        bcfg.sock_dir = td;
        bcfg.sock_name = "fp_e2e.v1";
        bcfg.state_dir = sdir;
        bcfg.fp_mode_conf_path = conf_p;
        bcfg.battery_cap_path = bat_p;
        bcfg.allow_self_uid = true;
        bcfg.test_hal_ops = &tops;

        struct dijun_fp_bridge *br = dijun_fp_bridge_create(&bcfg);
        CHECK(br != NULL && dijun_fp_bridge_start(br) == 0, "start e2e bridge");

        /* Stream covers:
         * 1) 10ms brush (10.000 -> 10.010): suppressed
         * 2) 19ms stationary brush (10.500 -> 10.519): suppressed
         * 3) 25ms hold w/ intermediate frame (11.000 -> 11.025 -> 11.040): down+up (#1)
         * 4) 40ms stationary hold WITHOUT duplicate ABS_MT_POSITION_X (12.000 -> 12.040): down+up (#2)
         * 5) 20ms exact stationary hold (13.000 -> 13.020): down+up (#3)
         * 6) 50ms BTN_INFO (0x152) key press (14.000 -> 14.050): down+up (#4)
         * 7) Multi-finger slot switch during debounce (slot0 tid=10 15ms + slot1 tid=11 10ms): suppressed
         * 8) Extreme INT64_MAX timestamp press+lift: no overflow/UB */
        struct input_event evs[58];
        memset(evs, 0, sizeof(evs));
        size_t ei = 0u;
        /* 1) 10ms brush */
        for (int i = 0; i < 5; ++i) { evs[ei + i].time.tv_sec = 10; evs[ei + i].time.tv_usec = 0; }
        evs[ei].type = EV_ABS; evs[ei].code = ABS_MT_SLOT;        evs[ei++].value = 0;
        evs[ei].type = EV_ABS; evs[ei].code = ABS_MT_TRACKING_ID; evs[ei++].value = 1;
        evs[ei].type = EV_ABS; evs[ei].code = ABS_MT_POSITION_X;  evs[ei++].value = 720;
        evs[ei].type = EV_ABS; evs[ei].code = ABS_MT_POSITION_Y;  evs[ei++].value = 2502;
        evs[ei].type = EV_SYN; evs[ei].code = SYN_REPORT;         evs[ei++].value = 0;
        for (int i = 0; i < 2; ++i) { evs[ei + i].time.tv_sec = 10; evs[ei + i].time.tv_usec = 10000; }
        evs[ei].type = EV_ABS; evs[ei].code = ABS_MT_TRACKING_ID; evs[ei++].value = -1;
        evs[ei].type = EV_SYN; evs[ei].code = SYN_REPORT;         evs[ei++].value = 0;
        /* 2) 19ms stationary brush */
        for (int i = 0; i < 4; ++i) { evs[ei + i].time.tv_sec = 10; evs[ei + i].time.tv_usec = 500000; }
        evs[ei].type = EV_ABS; evs[ei].code = ABS_MT_TRACKING_ID; evs[ei++].value = 2;
        evs[ei].type = EV_ABS; evs[ei].code = ABS_MT_POSITION_X;  evs[ei++].value = 720;
        evs[ei].type = EV_ABS; evs[ei].code = ABS_MT_POSITION_Y;  evs[ei++].value = 2502;
        evs[ei].type = EV_SYN; evs[ei].code = SYN_REPORT;         evs[ei++].value = 0;
        for (int i = 0; i < 2; ++i) { evs[ei + i].time.tv_sec = 10; evs[ei + i].time.tv_usec = 519000; }
        evs[ei].type = EV_ABS; evs[ei].code = ABS_MT_TRACKING_ID; evs[ei++].value = -1;
        evs[ei].type = EV_SYN; evs[ei].code = SYN_REPORT;         evs[ei++].value = 0;
        /* 3) 25ms hold with move */
        for (int i = 0; i < 4; ++i) { evs[ei + i].time.tv_sec = 11; evs[ei + i].time.tv_usec = 0; }
        evs[ei].type = EV_ABS; evs[ei].code = ABS_MT_TRACKING_ID; evs[ei++].value = 3;
        evs[ei].type = EV_ABS; evs[ei].code = ABS_MT_POSITION_X;  evs[ei++].value = 607;
        evs[ei].type = EV_ABS; evs[ei].code = ABS_MT_POSITION_Y;  evs[ei++].value = 2389;
        evs[ei].type = EV_SYN; evs[ei].code = SYN_REPORT;         evs[ei++].value = 0;
        for (int i = 0; i < 2; ++i) { evs[ei + i].time.tv_sec = 11; evs[ei + i].time.tv_usec = 25000; }
        evs[ei].type = EV_ABS; evs[ei].code = ABS_MT_POSITION_X;  evs[ei++].value = 608;
        evs[ei].type = EV_SYN; evs[ei].code = SYN_REPORT;         evs[ei++].value = 0;
        for (int i = 0; i < 2; ++i) { evs[ei + i].time.tv_sec = 11; evs[ei + i].time.tv_usec = 40000; }
        evs[ei].type = EV_ABS; evs[ei].code = ABS_MT_TRACKING_ID; evs[ei++].value = -1;
        evs[ei].type = EV_SYN; evs[ei].code = SYN_REPORT;         evs[ei++].value = 0;
        /* 4) 40ms stationary hold (no intermediate EV_ABS) */
        for (int i = 0; i < 4; ++i) { evs[ei + i].time.tv_sec = 12; evs[ei + i].time.tv_usec = 0; }
        evs[ei].type = EV_ABS; evs[ei].code = ABS_MT_TRACKING_ID; evs[ei++].value = 4;
        evs[ei].type = EV_ABS; evs[ei].code = ABS_MT_POSITION_X;  evs[ei++].value = 720;
        evs[ei].type = EV_ABS; evs[ei].code = ABS_MT_POSITION_Y;  evs[ei++].value = 2502;
        evs[ei].type = EV_SYN; evs[ei].code = SYN_REPORT;         evs[ei++].value = 0;
        for (int i = 0; i < 2; ++i) { evs[ei + i].time.tv_sec = 12; evs[ei + i].time.tv_usec = 40000; }
        evs[ei].type = EV_ABS; evs[ei].code = ABS_MT_TRACKING_ID; evs[ei++].value = -1;
        evs[ei].type = EV_SYN; evs[ei].code = SYN_REPORT;         evs[ei++].value = 0;
        /* 5) Exact 20ms stationary hold */
        for (int i = 0; i < 4; ++i) { evs[ei + i].time.tv_sec = 13; evs[ei + i].time.tv_usec = 0; }
        evs[ei].type = EV_ABS; evs[ei].code = ABS_MT_TRACKING_ID; evs[ei++].value = 5;
        evs[ei].type = EV_ABS; evs[ei].code = ABS_MT_POSITION_X;  evs[ei++].value = 824;
        evs[ei].type = EV_ABS; evs[ei].code = ABS_MT_POSITION_Y;  evs[ei++].value = 2616;
        evs[ei].type = EV_SYN; evs[ei].code = SYN_REPORT;         evs[ei++].value = 0;
        for (int i = 0; i < 2; ++i) { evs[ei + i].time.tv_sec = 13; evs[ei + i].time.tv_usec = 20000; }
        evs[ei].type = EV_ABS; evs[ei].code = ABS_MT_TRACKING_ID; evs[ei++].value = -1;
        evs[ei].type = EV_SYN; evs[ei].code = SYN_REPORT;         evs[ei++].value = 0;
        /* 6) 50ms BTN_INFO (0x152) key press */
        for (int i = 0; i < 2; ++i) { evs[ei + i].time.tv_sec = 14; evs[ei + i].time.tv_usec = 0; }
        evs[ei].type = EV_KEY; evs[ei].code = 0x152;              evs[ei++].value = 1;
        evs[ei].type = EV_SYN; evs[ei].code = SYN_REPORT;         evs[ei++].value = 0;
        for (int i = 0; i < 2; ++i) { evs[ei + i].time.tv_sec = 14; evs[ei + i].time.tv_usec = 50000; }
        evs[ei].type = EV_KEY; evs[ei].code = 0x152;              evs[ei++].value = 0;
        evs[ei].type = EV_SYN; evs[ei].code = SYN_REPORT;         evs[ei++].value = 0;
        /* 7) Multi-finger slot switch: slot0(tid=10) 15ms then replaced by slot1(tid=11) 10ms -> suppressed */
        for (int i = 0; i < 5; ++i) { evs[ei + i].time.tv_sec = 15; evs[ei + i].time.tv_usec = 0; }
        evs[ei].type = EV_ABS; evs[ei].code = ABS_MT_SLOT;        evs[ei++].value = 0;
        evs[ei].type = EV_ABS; evs[ei].code = ABS_MT_TRACKING_ID; evs[ei++].value = 10;
        evs[ei].type = EV_ABS; evs[ei].code = ABS_MT_POSITION_X;  evs[ei++].value = 720;
        evs[ei].type = EV_ABS; evs[ei].code = ABS_MT_POSITION_Y;  evs[ei++].value = 2502;
        evs[ei].type = EV_SYN; evs[ei].code = SYN_REPORT;         evs[ei++].value = 0;
        for (int i = 0; i < 6; ++i) { evs[ei + i].time.tv_sec = 15; evs[ei + i].time.tv_usec = 15000; }
        evs[ei].type = EV_ABS; evs[ei].code = ABS_MT_TRACKING_ID; evs[ei++].value = -1;
        evs[ei].type = EV_ABS; evs[ei].code = ABS_MT_SLOT;        evs[ei++].value = 1;
        evs[ei].type = EV_ABS; evs[ei].code = ABS_MT_TRACKING_ID; evs[ei++].value = 11;
        evs[ei].type = EV_ABS; evs[ei].code = ABS_MT_POSITION_X;  evs[ei++].value = 720;
        evs[ei].type = EV_ABS; evs[ei].code = ABS_MT_POSITION_Y;  evs[ei++].value = 2502;
        evs[ei].type = EV_SYN; evs[ei].code = SYN_REPORT;         evs[ei++].value = 0;
        for (int i = 0; i < 2; ++i) { evs[ei + i].time.tv_sec = 15; evs[ei + i].time.tv_usec = 25000; }
        evs[ei].type = EV_ABS; evs[ei].code = ABS_MT_TRACKING_ID; evs[ei++].value = -1;
        evs[ei].type = EV_SYN; evs[ei].code = SYN_REPORT;         evs[ei++].value = 0;
        /* 8) Extreme INT64_MAX timestamp saturation (must not wrap or trigger down with 0ms hold) */
        for (int i = 0; i < 4; ++i) { evs[ei + i].time.tv_sec = (time_t)INT64_MAX; evs[ei + i].time.tv_usec = 999000; }
        evs[ei].type = EV_ABS; evs[ei].code = ABS_MT_SLOT;        evs[ei++].value = 0;
        evs[ei].type = EV_ABS; evs[ei].code = ABS_MT_TRACKING_ID; evs[ei++].value = 12;
        evs[ei].type = EV_SYN; evs[ei].code = SYN_REPORT;         evs[ei++].value = 0;
        evs[ei].type = EV_ABS; evs[ei].code = ABS_MT_TRACKING_ID; evs[ei++].value = -1;
        evs[ei].time.tv_sec = (time_t)INT64_MAX; evs[ei].time.tv_usec = 999000;
        evs[ei].type = EV_SYN; evs[ei].code = SYN_REPORT;         evs[ei++].value = 0;
        CHECK(ei <= 58u, "ev stream fits buffer");
        CHECK(write_all_file(ev_p, evs, ei * sizeof(evs[0]), 0600) == 0, "write e2e evdev stream");

        /* Start active enroll session on bridge to also verify immediate (<250ms) haptic dedup */
        char spath_e2e[576];
        snprintf(spath_e2e, sizeof(spath_e2e), "%s/fp_e2e.v1", td);
        int efd = connect_seqpacket(spath_e2e);
        CHECK(efd >= 0, "connect e2e enroll");
        struct dijun_fp_enroll_req eer;
        memset(&eer, 0, sizeof(eer));
        eer.schedule_id = 4201ULL; eer.user_id = 100u; eer.total_steps = 4u;
        CHECK(dijun_fp_sock_send(efd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                                 DIJUN_FP_OP_ENROLL_START, 1u, &eer, (uint32_t)sizeof(eer)) == 0,
              "start e2e enroll");
        struct dijun_sc_hdr erh;
        CHECK(dijun_fp_sock_recv(efd, &erh, NULL, 0u, 300) == 0 && erh.status == 0, "e2e enroll resp");

        pid_t fpid = fork();
        CHECK(fpid >= 0, "fork fod_bin");
        if (fpid == 0) {
            umask(0);
            char a1[560], a2[560], a3[560], a4[560], a5[560], a6[560], a7[560];
            snprintf(a1, sizeof(a1), "--evdev=%s", ev_p);
            snprintf(a2, sizeof(a2), "--xiaomi-touch=%s", xm_p);
            snprintf(a3, sizeof(a3), "--fp-mode-conf=%s", conf_p);
            snprintf(a4, sizeof(a4), "--battery-cap=%s", bat_p);
            snprintf(a5, sizeof(a5), "--backlight=%s", bri_p);
            snprintf(a6, sizeof(a6), "--sock-dir=%s", td);
            snprintf(a7, sizeof(a7), "--diag=%s", diag_p);
            execl(fod_bin, fod_bin, a1, a2, a3, a4, a5, a6, "--sock-name=fp_e2e.v1", a7, "--once-eof", (char *)NULL);
            _exit(127);
        }
        int status = 0;
        CHECK(waitpid(fpid, &status, 0) == fpid && WIFEXITED(status) && WEXITSTATUS(status) == 0,
              "fod_bin --once-eof rc=0");
        close(efd);
        CHECK(atomic_load(&mh.ptr_down_cnt) == 4 && atomic_load(&mh.ptr_up_cnt) == 4,
              "exact 4 downs + 4 ups forwarded (25ms move, 40ms/20ms stationary, 50ms BTN_INFO; 10ms/19ms/slot-switch/sat suppressed)");

        struct stat dst;
        CHECK(stat(diag_p, &dst) == 0 && (dst.st_mode & 0777) == 0644, "fod_bin diag mode == 0644");
        char *dtxt = read_whole_file(diag_p, NULL);
        CHECK(dtxt != NULL &&
              strstr(dtxt, "fod_debounce_suppressed held_ms=10 delay_ms=20") != NULL &&
              strstr(dtxt, "fod_debounce_suppressed held_ms=19 delay_ms=20") != NULL &&
              strstr(dtxt, "fod_haptic_dedup enroll_op=1 haptic_on_enroll_touch=0") != NULL,
              "diag logs 10ms/19ms debounce suppression and enroll haptic dedup");
        free(dtxt);

        dijun_fp_bridge_stop(br);
        dijun_fp_bridge_destroy(br);
        pthread_mutex_destroy(&mh.mu);
    }
    return 0;
}

static int test_t7_bridge_tip10005_and_failclosed(const char *td)
{
    CHECK(DIJUN_FP_TIP_OHOS_ENROLL_PROGRESS == 10005, "DIJUN_FP_TIP_OHOS_ENROLL_PROGRESS == 10005");

    uint8_t hat[69];
    memset(hat, 0, sizeof(hat));
    uint64_t ch = 0x1122334455667788ULL;
    const char *reason = NULL;
    CHECK(dijun_goodix_hal_validate_hat69(NULL, ch, &reason) == -EINVAL, "null hat rejected");
    hat[0] = 0xFEu;
    CHECK(dijun_goodix_hal_validate_hat69(hat, ch, &reason) == -EPROTO, "version!=0 rejected");
    hat[0] = 0u;
    memcpy(hat + 1u, &ch, 8u);
    CHECK(dijun_goodix_hal_validate_hat69(hat, ch, &reason) == -EACCES && strcmp(reason, "hat_zero_mac") == 0,
          "zero MAC rejected");
    memcpy(hat + 37u, "DJFFW43!", 8u);
    CHECK(dijun_goodix_hal_validate_hat69(hat, ch, &reason) == -EACCES && strcmp(reason, "hat_fail_tag") == 0,
          "DJFFW4 fail tag rejected");
    memset(hat + 37u, 0x3Cu, 32u);
    CHECK(dijun_goodix_hal_validate_hat69(hat, ch ^ 1ULL, &reason) == -EACCES &&
          strcmp(reason, "hat_challenge_mismatch") == 0,
          "challenge mismatch rejected");
    CHECK(dijun_goodix_hal_validate_hat69(hat, ch, &reason) == 0 && strcmp(reason, "ok") == 0,
          "valid HAT69 accepted");
    char dnull[32];
    CHECK(dijun_goodix_hal_copy_enroll_diag(NULL, dnull, sizeof(dnull)) == -EINVAL &&
          strcmp(dnull, "hal_null") == 0, "copy_enroll_diag NULL safe");

    char sdir[512], spath[576], ea_path[576];
    snprintf(sdir, sizeof(sdir), "%s/t7_state", td);
    CHECK(mkdir(sdir, 0700) == 0, "mkdir t7_state");
    snprintf(spath, sizeof(spath), "%s/fp_t7.v1", td);
    snprintf(ea_path, sizeof(ea_path), "%s/%s", sdir, DIJUN_FP_ENROLL_ACTIVE_FILE_NAME);

    struct mock_hal mh;
    memset(&mh, 0, sizeof(mh));
    pthread_mutex_init(&mh.mu, NULL);
    struct dijun_goodix_hal_test_ops tops;
    memset(&tops, 0, sizeof(tops));
    tops.driver_ctx = &mh;
    tops.simulated_ready_mask = DIJUN_FP_HW_READY_MFP_AIDL;
    tops.simulated_mfp_pid = 8888;
    tops.open_hal = mhal_open;
    tops.close_hal = mhal_close;
    tops.enroll = mhal_enroll;
    tops.cancel = mhal_cancel;
    tops.revoke_challenge = mhal_revoke;
    tops.mint_gatekeeper_hat = mhal_mint_hat;
    tops.is_alive = mhal_alive;

    struct dijun_fp_bridge_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.sock_dir = td;
    cfg.sock_name = "fp_t7.v1";
    cfg.state_dir = sdir;
    cfg.allow_self_uid = true;
    cfg.test_hal_ops = &tops;

    struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
    CHECK(br != NULL && dijun_fp_bridge_start(br) == 0, "start t7 bridge");

    char *ea0 = read_whole_file(ea_path, NULL);
    CHECK(ea0 != NULL && strcmp(ea0, "0\n") == 0, "initial enroll_active is 0");
    free(ea0);

    pthread_mutex_lock(&mh.mu); mh.enroll_mode = 0; pthread_mutex_unlock(&mh.mu);
    int fd = connect_seqpacket(spath);
    CHECK(fd >= 0, "connect t7a");
    struct dijun_fp_enroll_req er;
    memset(&er, 0, sizeof(er));
    er.schedule_id = 5001ULL; er.user_id = 100u; er.total_steps = 4u; er.challenge = 0xCAFEULL;
    CHECK(dijun_fp_sock_send(fd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                             DIJUN_FP_OP_ENROLL_START, 1u, &er, (uint32_t)sizeof(er)) == 0, "send enroll");
    int tip_10005 = 0;
    bool got_ok = false;
    uint8_t rx[512];
    for (int i = 0; i < 10 && !got_ok; ++i) {
        struct dijun_sc_hdr h;
        memset(&h, 0, sizeof(h));
        if (dijun_fp_sock_recv(fd, &h, rx, (uint32_t)sizeof(rx), 300) != 0) break;
        if (h.msg_type == DIJUN_MSG_ASYNC_EVT && h.payload_len >= sizeof(struct dijun_fp_async_evt)) {
            struct dijun_fp_async_evt ev;
            memcpy(&ev, rx, sizeof(ev));
            if (ev.evt_kind == DIJUN_FP_EVT_TIP) {
                CHECK(ev.result_or_tip_code == 10005, "enroll progress tip MUST be 10005 (not 0)");
                tip_10005++;
            } else if (ev.evt_kind == DIJUN_FP_EVT_RESULT) {
                CHECK(ev.result_or_tip_code == 0 && ev.template_id != 0ULL && ev.auth_token.version == 0u,
                      "enroll final result ok");
                got_ok = true;
            }
        }
    }
    close(fd);
    CHECK(tip_10005 == 4 && got_ok, "received all 4 tip=10005 events + RESULT ok");
    char *ea_done = read_whole_file(ea_path, NULL);
    CHECK(ea_done != NULL && strcmp(ea_done, "0\n") == 0, "enroll_active reset to 0 after completion");
    free(ea_done);

    pthread_mutex_lock(&mh.mu); mh.enroll_mode = 1; pthread_mutex_unlock(&mh.mu);
    fd = connect_seqpacket(spath);
    CHECK(fd >= 0, "connect t7b");
    er.schedule_id = 5002ULL;
    CHECK(dijun_fp_sock_send(fd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                             DIJUN_FP_OP_ENROLL_START, 2u, &er, (uint32_t)sizeof(er)) == 0, "send enroll fid0");
    int t7b_tips = 0;
    bool t7b_saw_100 = false;
    bool t7b_rejected = false;
    for (int i = 0; i < 8 && !t7b_rejected; ++i) {
        struct dijun_sc_hdr h;
        memset(&h, 0, sizeof(h));
        if (dijun_fp_sock_recv(fd, &h, rx, (uint32_t)sizeof(rx), 300) != 0) break;
        if (h.msg_type == DIJUN_MSG_ASYNC_EVT && h.payload_len >= sizeof(struct dijun_fp_async_evt)) {
            struct dijun_fp_async_evt ev;
            memcpy(&ev, rx, sizeof(ev));
            if (ev.evt_kind == DIJUN_FP_EVT_TIP) {
                t7b_tips++;
                if (ev.remaining_pct == 0u || ev.remaining_samples == 0u) t7b_saw_100 = true;
            } else if (ev.evt_kind == DIJUN_FP_EVT_RESULT) {
                CHECK(ev.result_or_tip_code == 1 && ev.template_id == 0ULL &&
                      ev.auth_token.version == 0xFEu && memcmp(ev.auth_token.hmac, "DJFFW4", 6u) == 0,
                      "hw_fid==0 strictly rejected with version=0xFE + DJFFW4 tag");
                t7b_rejected = true;
            }
        }
    }
    close(fd);
    CHECK(t7b_tips == 1 && !t7b_saw_100 && t7b_rejected, "hw_fid==0 did NOT emit bogus 100% tip");

    pthread_mutex_lock(&mh.mu); mh.enroll_mode = 2; pthread_mutex_unlock(&mh.mu);
    fd = connect_seqpacket(spath);
    CHECK(fd >= 0, "connect t7c");
    er.schedule_id = 5003ULL;
    CHECK(dijun_fp_sock_send(fd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                             DIJUN_FP_OP_ENROLL_START, 3u, &er, (uint32_t)sizeof(er)) == 0, "send enroll active");
    struct dijun_sc_hdr rh;
    memset(&rh, 0, sizeof(rh));
    CHECK(dijun_fp_sock_recv(fd, &rh, rx, (uint32_t)sizeof(rx), 300) == 0 && rh.status == 0, "enroll resp ok");
    char *ea_on = read_whole_file(ea_path, NULL);
    CHECK(ea_on != NULL && strcmp(ea_on, "1\n") == 0, "enroll_active is 1 while enrolling");
    free(ea_on);

    int qfd = connect_seqpacket(spath);
    CHECK(qfd >= 0, "connect qfd");
    CHECK(dijun_fp_sock_send(qfd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                             DIJUN_FP_OP_GET_HW_STATUS, 4u, NULL, 0u) == 0, "send hw status");
    struct dijun_fp_hw_status_resp hws;
    memset(&hws, 0, sizeof(hws));
    CHECK(dijun_fp_sock_recv(qfd, &rh, (uint8_t *)&hws, (uint32_t)sizeof(hws), 300) == 0, "recv hw status");
    CHECK((hws.fw_info_byte & DIJUN_FP_FW_FLAG_ENROLL_OP) != 0u && hws.enrolled_count == 1u,
          "fw_info_byte reports ENROLL_OP and hw_fid==0 did not increment enrolled_count");
    close(qfd);

    close(fd);
    bool reset_ok = false;
    for (int w = 0; w < 30; ++w) {
        char *ea_off = read_whole_file(ea_path, NULL);
        if (ea_off && strcmp(ea_off, "0\n") == 0) {
            reset_ok = true;
            free(ea_off);
            break;
        }
        free(ea_off);
        usleep(10000);
    }
    CHECK(reset_ok, "enroll_active reset to 0 on owner disconnect");

    pthread_mutex_lock(&mh.mu); mh.enroll_mode = 3; pthread_mutex_unlock(&mh.mu);
    fd = connect_seqpacket(spath);
    CHECK(fd >= 0, "connect t7d");
    er.schedule_id = 5004ULL;
    CHECK(dijun_fp_sock_send(fd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                             DIJUN_FP_OP_ENROLL_START, 5u, &er, (uint32_t)sizeof(er)) == 0, "send enroll u32max");
    bool got_u32_tip = false;
    for (int i = 0; i < 4 && !got_u32_tip; ++i) {
        if (dijun_fp_sock_recv(fd, &rh, rx, (uint32_t)sizeof(rx), 300) != 0) break;
        if (rh.msg_type == DIJUN_MSG_ASYNC_EVT && rh.payload_len >= sizeof(struct dijun_fp_async_evt)) {
            struct dijun_fp_async_evt ev;
            memcpy(&ev, rx, sizeof(ev));
            if (ev.evt_kind == DIJUN_FP_EVT_TIP && ev.result_or_tip_code == 10005 && ev.remaining_pct <= 100u) {
                got_u32_tip = true;
            }
        }
    }
    close(fd);
    CHECK(got_u32_tip, "UINT32_MAX remaining handled without overflow/div0");

    pthread_mutex_lock(&mh.mu); mh.enroll_mode = 2; mh.mint_fail_rc = -EACCES; pthread_mutex_unlock(&mh.mu);
    fd = connect_seqpacket(spath);
    CHECK(fd >= 0, "connect t7e");
    er.schedule_id = 5005ULL;
    CHECK(dijun_fp_sock_send(fd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                             DIJUN_FP_OP_ENROLL_START, 6u, &er, (uint32_t)sizeof(er)) == 0, "send enroll mint fail");
    bool got_mfail = false;
    for (int i = 0; i < 6 && !got_mfail; ++i) {
        if (dijun_fp_sock_recv(fd, &rh, rx, (uint32_t)sizeof(rx), 300) != 0) break;
        if (rh.msg_type == DIJUN_MSG_ASYNC_EVT && rh.payload_len >= sizeof(struct dijun_fp_async_evt)) {
            struct dijun_fp_async_evt ev;
            memcpy(&ev, rx, sizeof(ev));
            if (ev.evt_kind == DIJUN_FP_EVT_RESULT && ev.result_or_tip_code == 1) got_mfail = true;
        }
    }
    close(fd);
    CHECK(got_mfail, "mint_fail rejected Fail-Closed");

    /* 7f: Synthetic non-zero finger_sample_id rejected Fail-Closed */
    pthread_mutex_lock(&mh.mu); mh.mint_fail_rc = 0; mh.enroll_mode = 0; pthread_mutex_unlock(&mh.mu);
    fd = connect_seqpacket(spath);
    CHECK(fd >= 0, "connect t7f");
    er.schedule_id = 5006ULL;
    er.finger_sample_id = 0xDEADBEEFULL;
    CHECK(dijun_fp_sock_send(fd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                             DIJUN_FP_OP_ENROLL_START, 7u, &er, (uint32_t)sizeof(er)) == 0, "send synth enroll");
    bool got_srej = false;
    for (int i = 0; i < 6 && !got_srej; ++i) {
        if (dijun_fp_sock_recv(fd, &rh, rx, (uint32_t)sizeof(rx), 300) != 0) break;
        if (rh.msg_type == DIJUN_MSG_ASYNC_EVT && rh.payload_len >= sizeof(struct dijun_fp_async_evt)) {
            struct dijun_fp_async_evt ev;
            memcpy(&ev, rx, sizeof(ev));
            if (ev.evt_kind == DIJUN_FP_EVT_RESULT && ev.result_or_tip_code == 1 && ev.template_id == 0ULL) {
                got_srej = true;
            }
        }
    }
    close(fd);
    CHECK(got_srej, "synthetic sample_id strictly rejected");

    /* 7g: HAT69 challenge mismatch in test_ops mint_gatekeeper_hat strictly rejected */
    er.finger_sample_id = 0ULL;
    pthread_mutex_lock(&mh.mu); mh.mint_bad_chal = true; mh.enroll_mode = 2; pthread_mutex_unlock(&mh.mu);
    fd = connect_seqpacket(spath);
    CHECK(fd >= 0, "connect t7g");
    er.schedule_id = 5007ULL;
    er.challenge = 0x99887766ULL;
    CHECK(dijun_fp_sock_send(fd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                             DIJUN_FP_OP_ENROLL_START, 8u, &er, (uint32_t)sizeof(er)) == 0, "send bad chal");
    bool got_bchal = false;
    for (int i = 0; i < 6 && !got_bchal; ++i) {
        if (dijun_fp_sock_recv(fd, &rh, rx, (uint32_t)sizeof(rx), 300) != 0) break;
        if (rh.msg_type == DIJUN_MSG_ASYNC_EVT && rh.payload_len >= sizeof(struct dijun_fp_async_evt)) {
            struct dijun_fp_async_evt ev;
            memcpy(&ev, rx, sizeof(ev));
            if (ev.evt_kind == DIJUN_FP_EVT_RESULT && ev.result_or_tip_code == 1) got_bchal = true;
        }
    }
    close(fd);
    CHECK(got_bchal, "HAT69 challenge mismatch rejected Fail-Closed");
    pthread_mutex_lock(&mh.mu); mh.mint_bad_chal = false; pthread_mutex_unlock(&mh.mu);

    /* 7h: rem_pct never rounds to 0 (100%) while remaining_samples > 0 (denom=101, rem=1 -> 99%) */
    pthread_mutex_lock(&mh.mu); mh.enroll_mode = 5; pthread_mutex_unlock(&mh.mu);
    fd = connect_seqpacket(spath);
    CHECK(fd >= 0, "connect t7h");
    er.schedule_id = 5008ULL;
    CHECK(dijun_fp_sock_send(fd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                             DIJUN_FP_OP_ENROLL_START, 9u, &er, (uint32_t)sizeof(er)) == 0, "send 101-step");
    uint32_t rem1_pct = 999u;
    for (int i = 0; i < 6; ++i) {
        if (dijun_fp_sock_recv(fd, &rh, rx, (uint32_t)sizeof(rx), 300) != 0) break;
        if (rh.msg_type == DIJUN_MSG_ASYNC_EVT && rh.payload_len >= sizeof(struct dijun_fp_async_evt)) {
            struct dijun_fp_async_evt ev;
            memcpy(&ev, rx, sizeof(ev));
            if (ev.evt_kind == DIJUN_FP_EVT_TIP && ev.remaining_samples == 1u) {
                rem1_pct = ev.remaining_pct;
                break;
            }
        }
    }
    close(fd);
    CHECK(rem1_pct == 1u, "remaining=1/101 clamps rem_pct to 1 (99%, never bogus 100%)");

    /* 7i: happens-before on SIM_FINGER_SAMPLE and touch_nonzero_sample_forbidden resets fp_enroll_active BEFORE RESULT */
    pthread_mutex_lock(&mh.mu); mh.enroll_mode = 2; pthread_mutex_unlock(&mh.mu);
    fd = connect_seqpacket(spath);
    CHECK(fd >= 0, "connect t7i sim");
    er.schedule_id = 5009ULL;
    CHECK(dijun_fp_sock_send(fd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                             DIJUN_FP_OP_ENROLL_START, 10u, &er, (uint32_t)sizeof(er)) == 0, "start enroll sim");
    CHECK(dijun_fp_sock_recv(fd, &rh, rx, (uint32_t)sizeof(rx), 300) == 0 && rh.status == 0, "resp enroll sim");
    struct dijun_fp_screen_cmd_req scr;
    memset(&scr, 0, sizeof(scr));
    scr.command_id = DIJUN_FP_CMD_SIM_FINGER_SAMPLE;
    CHECK(dijun_fp_sock_send(fd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                             DIJUN_FP_OP_SCREEN_COMMAND, 11u, &scr, (uint32_t)sizeof(scr)) == 0, "send sim sample");
    bool got_sim_rej = false;
    for (int i = 0; i < 6 && !got_sim_rej; ++i) {
        if (dijun_fp_sock_recv(fd, &rh, rx, (uint32_t)sizeof(rx), 300) != 0) break;
        if (rh.msg_type == DIJUN_MSG_ASYNC_EVT && rh.payload_len >= sizeof(struct dijun_fp_async_evt)) {
            struct dijun_fp_async_evt ev;
            memcpy(&ev, rx, sizeof(ev));
            if (ev.evt_kind == DIJUN_FP_EVT_RESULT && ev.result_or_tip_code == 1) {
                char *ea_now = read_whole_file(ea_path, NULL);
                CHECK(ea_now != NULL && strcmp(ea_now, "0\n") == 0,
                      "SIM_FINGER_SAMPLE resets enroll_active BEFORE sending RESULT");
                free(ea_now);
                got_sim_rej = true;
            }
        }
    }
    close(fd);
    CHECK(got_sim_rej, "sim_sample rejected active enroll");

    fd = connect_seqpacket(spath);
    CHECK(fd >= 0, "connect t7i touch");
    er.schedule_id = 5010ULL;
    CHECK(dijun_fp_sock_send(fd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                             DIJUN_FP_OP_ENROLL_START, 12u, &er, (uint32_t)sizeof(er)) == 0, "start enroll touch");
    CHECK(dijun_fp_sock_recv(fd, &rh, rx, (uint32_t)sizeof(rx), 300) == 0 && rh.status == 0, "resp enroll touch");
    struct dijun_fp_touch_req bad_tr;
    memset(&bad_tr, 0, sizeof(bad_tr));
    bad_tr.is_down = 1u;
    bad_tr.finger_sample_id = 0x1234ULL;
    CHECK(dijun_fp_sock_send(fd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                             DIJUN_FP_OP_TOUCH_EVENT, 13u, &bad_tr, (uint32_t)sizeof(bad_tr)) == 0, "send bad touch");
    bool got_tr_rej = false;
    for (int i = 0; i < 6 && !got_tr_rej; ++i) {
        if (dijun_fp_sock_recv(fd, &rh, rx, (uint32_t)sizeof(rx), 300) != 0) break;
        if (rh.msg_type == DIJUN_MSG_ASYNC_EVT && rh.payload_len >= sizeof(struct dijun_fp_async_evt)) {
            struct dijun_fp_async_evt ev;
            memcpy(&ev, rx, sizeof(ev));
            if (ev.evt_kind == DIJUN_FP_EVT_RESULT && ev.result_or_tip_code == 1) {
                char *ea_now = read_whole_file(ea_path, NULL);
                CHECK(ea_now != NULL && strcmp(ea_now, "0\n") == 0,
                      "touch_nonzero_sample resets enroll_active BEFORE sending RESULT");
                free(ea_now);
                got_tr_rej = true;
            }
        }
    }
    close(fd);
    CHECK(got_tr_rej, "touch_nonzero_sample rejected active enroll");

    /* 7j: RAII enroll_active timeout reset + transient rename failure retry */
    dijun_fp_bridge_test_set_enroll_timeout_ms(br, 60ULL);
    fd = connect_seqpacket(spath);
    CHECK(fd >= 0, "connect t7j");
    er.schedule_id = 5011ULL;
    CHECK(dijun_fp_sock_send(fd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                             DIJUN_FP_OP_ENROLL_START, 14u, &er, (uint32_t)sizeof(er)) == 0, "start enroll timeout");
    CHECK(dijun_fp_sock_recv(fd, &rh, rx, (uint32_t)sizeof(rx), 300) == 0 && rh.status == 0, "resp enroll timeout");
    /* Inject transient obstruction: replace fp_enroll_active with directory while timeout fires */
    CHECK(unlink(ea_path) == 0 && mkdir(ea_path, 0700) == 0, "obstruct enroll_active with dir");
    usleep(100000);
    /* Remove obstruction: bridge_event_loop must RETRY and still write "0\n" */
    CHECK(rmdir(ea_path) == 0, "clear enroll_active obstruction");
    bool to_reset_ok = false;
    for (int w = 0; w < 30; ++w) {
        char *ea_to = read_whole_file(ea_path, NULL);
        if (ea_to && strcmp(ea_to, "0\n") == 0) {
            to_reset_ok = true;
            free(ea_to);
            break;
        }
        free(ea_to);
        usleep(15000);
    }
    close(fd);
    CHECK(to_reset_ok, "RAII enroll_active timeout retries after transient failure and resets to 0");
    dijun_fp_bridge_test_set_enroll_timeout_ms(br, DIJUN_FP_ENROLL_ACTIVE_TIMEOUT_MS);

    /* 7k: slots_full emits ZERO bogus 100% tip=10005 before Fail-Closed reject */
    pthread_mutex_lock(&mh.mu); mh.enroll_mode = 6; mh.next_fid = 900u; pthread_mutex_unlock(&mh.mu);
    /* Slot 0 is already occupied by fid=777 from 7a; fill slots 1..4 then attempt slot 5 (6th) */
    int sf_tips = -1, sf_rc = -1;
    for (int k = 0; k < 5; ++k) {
        fd = connect_seqpacket(spath);
        CHECK(fd >= 0, "connect t7k");
        er.schedule_id = 5100ULL + (uint64_t)k;
        CHECK(dijun_fp_sock_send(fd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                                 DIJUN_FP_OP_ENROLL_START, 20u + (uint32_t)k, &er, (uint32_t)sizeof(er)) == 0,
              "send enroll slot fill");
        int tcnt = 0, rres = -1;
        for (int i = 0; i < 6; ++i) {
            if (dijun_fp_sock_recv(fd, &rh, rx, (uint32_t)sizeof(rx), 300) != 0) break;
            if (rh.msg_type == DIJUN_MSG_ASYNC_EVT && rh.payload_len >= sizeof(struct dijun_fp_async_evt)) {
                struct dijun_fp_async_evt ev;
                memcpy(&ev, rx, sizeof(ev));
                if (ev.evt_kind == DIJUN_FP_EVT_TIP) tcnt++;
                if (ev.evt_kind == DIJUN_FP_EVT_RESULT) { rres = ev.result_or_tip_code; break; }
            }
        }
        close(fd);
        if (k < 4) {
            CHECK(tcnt == 1 && rres == 0, "slot fill enroll ok");
        } else {
            sf_tips = tcnt;
            sf_rc = rres;
        }
    }
    CHECK(sf_tips == 0 && sf_rc == 1, "slots_full emits ZERO bogus 100% tip and rejects rc=1");

    dijun_fp_bridge_stop(br);
    dijun_fp_bridge_destroy(br);
    pthread_mutex_destroy(&mh.mu);

    char dlog[576];
    snprintf(dlog, sizeof(dlog), "%s/fp_sidecar_diag.log", sdir);
    char *dtxt = read_whole_file(dlog, NULL);
    CHECK(dtxt != NULL && strstr(dtxt, "hal_enroll_failed") != NULL &&
          strstr(dtxt, "test_mint_hat_fail") != NULL &&
          strstr(dtxt, "hat_challenge_mismatch") != NULL &&
          strstr(dtxt, "enroll_active_timeout_reset") != NULL &&
          strstr(dtxt, "reason=slots_full") != NULL,
          "detailed HAT69/timeout/slots_full enroll diagnostics recorded in diag log");
    free(dtxt);
    return 0;
}

static bool has_fchmod_code_call(const char *txt, size_t len)
{
    bool in_blk = false, in_line = false, in_str = false;
    for (size_t i = 0u; i < len; ++i) {
        char c = txt[i];
        char nxt = (i + 1u < len) ? txt[i + 1u] : '\0';
        if (in_blk) {
            if (c == '*' && nxt == '/') { in_blk = false; ++i; }
            continue;
        }
        if (in_line) {
            if (c == '\n') in_line = false;
            continue;
        }
        if (in_str) {
            if (c == '\\' && nxt != '\0') { ++i; continue; }
            if (c == '"') in_str = false;
            continue;
        }
        if (c == '/' && nxt == '*') { in_blk = true; ++i; continue; }
        if (c == '/' && nxt == '/') { in_line = true; ++i; continue; }
        if (c == '"') { in_str = true; continue; }
        if ((i == 0u || !(txt[i - 1u] == '_' || (txt[i - 1u] >= 'a' && txt[i - 1u] <= 'z') ||
                          (txt[i - 1u] >= 'A' && txt[i - 1u] <= 'Z'))) &&
            ((i + 7u <= len && memcmp(txt + i, "fchmod(", 7u) == 0) ||
             (i + 9u <= len && memcmp(txt + i, "fchmodat(", 9u) == 0))) {
            return true;
        }
    }
    return false;
}

static int test_t8_static_source_guards(const char *src_root)
{
    static const char *const k_files[] = {
        "fingerprint-vdi/dijun_fod_touch_bridge.c",
        "fingerprint-vdi/fp_mode.conf.default",
        "fingerprint-vdi/fingerprint_auth_vdi_2_0.cpp",
        "fingerprint-vdi/dijun_fp_sidecar_bridge.c",
        "fingerprint-vdi/goodix_us_hal_client.c",
        "fingerprint-vdi/dijun_fp_proto.h",
        "mfp-ctl/dijun_fp_mfp_ctl.c",
    };
    for (size_t i = 0u; i < sizeof(k_files) / sizeof(k_files[0]); ++i) {
        char p[640];
        snprintf(p, sizeof(p), "%s/%s", src_root, k_files[i]);
        size_t len = 0u;
        char *txt = read_whole_file(p, &len);
        CHECK(txt != NULL && len > 0u, "read source file for guard");
        for (size_t k = 0u; k + 1u < len; ++k) {
            CHECK(!((unsigned char)txt[k] == 0xC2u && (unsigned char)txt[k + 1u] == 0xB7u),
                  "zero U+00B7 in source");
        }
        CHECK(!has_fchmod_code_call(txt, len), "zero fchmod/fchmodat call in code");
        CHECK(strstr(txt, "opendir(\"/proc") == NULL, "zero opendir(/proc) full scan");

        if (strcmp(k_files[i], "fingerprint-vdi/dijun_fp_sidecar_bridge.c") == 0 ||
            strcmp(k_files[i], "fingerprint-vdi/goodix_us_hal_client.c") == 0) {
            CHECK(strstr(txt, "\"/proc") == NULL, "zero /proc literal in bridge/goodix");
        }
        if (strcmp(k_files[i], "fingerprint-vdi/dijun_fod_touch_bridge.c") == 0) {
            CHECK(strstr(txt, "Touch_Edge_Filter") == NULL, "zero Touch_Edge_Filter mode 6");
            CHECK(strstr(txt, "mode = 6") == NULL && strstr(txt, "mode=6") == NULL, "zero mode 6 assignment");
            CHECK(strstr(txt, "0666") == NULL, "zero 0666 diag permission in fod bridge");
        }
        if (strcmp(k_files[i], "mfp-ctl/dijun_fp_mfp_ctl.c") == 0) {
            CHECK(strstr(txt, "scan_sidecar_procs") == NULL, "legacy scan_sidecar_procs removed");
        }
        free(txt);
    }
    return 0;
}

static int test_t9_diag_perm_and_symlink(const char *td)
{
    mode_t old_um = umask(0);
    char dp[512], decoy[512], sym[512];
    snprintf(dp, sizeof(dp), "%s/fod_perm_check.log", td);
    snprintf(decoy, sizeof(decoy), "%s/decoy.txt", td);
    snprintf(sym, sizeof(sym), "%s/fod_sym.log", td);

    CHECK(dijun_fod_write_diag_line(dp, "perm_test_ok") == 0, "write diag line");
    struct stat st;
    CHECK(stat(dp, &st) == 0, "stat diag file");
    CHECK((st.st_mode & 0777) == 0644, "diag file created with exact mode 0644 under umask(0)");

    CHECK(write_all_file(decoy, "UNTOUCHED\n", 10u, 0600) == 0, "write decoy");
    CHECK(symlink(decoy, sym) == 0, "create symlink diag");
    CHECK(dijun_fod_write_diag_line(sym, "pwn") == -ELOOP, "symlink diag rejected with -ELOOP");
    char dfifo[512];
    snprintf(dfifo, sizeof(dfifo), "%s/fod_diag.fifo", td);
    CHECK(mkfifo(dfifo, 0600) == 0, "mkfifo diag");
    CHECK(dijun_fod_write_diag_line(dfifo, "nohang") < 0, "FIFO diag rejected without blocking");
    char *dt = read_whole_file(decoy, NULL);
    CHECK(dt != NULL && strcmp(dt, "UNTOUCHED\n") == 0, "decoy untouched after symlink attempt");
    free(dt);

    char sdir[512], bd[576], bea[576];
    snprintf(sdir, sizeof(sdir), "%s/t9_state", td);
    CHECK(mkdir(sdir, 0700) == 0, "mkdir t9_state");
    struct dijun_fp_bridge_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.sock_dir = td;
    cfg.sock_name = "fp_t9.v1";
    cfg.state_dir = sdir;
    cfg.allow_self_uid = true;
    struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
    CHECK(br != NULL && dijun_fp_bridge_start(br) == 0, "start t9 bridge");
    char spath[576];
    snprintf(spath, sizeof(spath), "%s/fp_t9.v1", td);
    int fd = connect_seqpacket(spath);
    CHECK(fd >= 0, "connect t9");
    struct dijun_fp_cancel_req cr = { 1ULL };
    (void)dijun_fp_sock_send(fd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                             DIJUN_FP_OP_CANCEL, 1u, &cr, (uint32_t)sizeof(cr));
    struct dijun_sc_hdr rh;
    (void)dijun_fp_sock_recv(fd, &rh, NULL, 0u, 200);
    close(fd);
    dijun_fp_bridge_stop(br);
    dijun_fp_bridge_destroy(br);
    snprintf(bd, sizeof(bd), "%s/fp_sidecar_diag.log", sdir);
    CHECK(stat(bd, &st) == 0 && (st.st_mode & 0777) == 0640, "sidecar diag file mode == 0640");
    snprintf(bea, sizeof(bea), "%s/fp_enroll_active", sdir);
    CHECK(stat(bea, &st) == 0 && (st.st_mode & 0777) == 0640, "fp_enroll_active mode == 0640");

    umask(old_um);
    return 0;
}

static int test_t10_pidfile_security_and_reuse(const char *td)
{
    pid_t pid = -1;
    CHECK(dijun_fp_parse_pid_text("1234\n", &pid) == 0 && pid == 1234, "valid pid");
    CHECK(dijun_fp_parse_pid_text("  4194304 \r\n", &pid) == 0 && pid == 4194304, "max valid pid");
    CHECK(dijun_fp_parse_pid_text("", &pid) != 0, "empty rejected");
    CHECK(dijun_fp_parse_pid_text("0\n", &pid) != 0, "pid 0 rejected");
    CHECK(dijun_fp_parse_pid_text("1\n", &pid) != 0, "pid 1 rejected");
    CHECK(dijun_fp_parse_pid_text("-42\n", &pid) != 0, "negative pid rejected");
    CHECK(dijun_fp_parse_pid_text("+42\n", &pid) != 0, "explicit plus rejected");
    CHECK(dijun_fp_parse_pid_text("123abc\n", &pid) != 0, "trailing garbage rejected");
    CHECK(dijun_fp_parse_pid_text("4194305\n", &pid) != 0, "pid > PID_MAX_LIMIT rejected");
    CHECK(dijun_fp_parse_pid_text("9999999999999999999999\n", &pid) != 0, "ERANGE overflow rejected");

    char proot[512], pself[576], cmd_p[640], pf[512], decoy[512], sym[512], dirp[512];
    pid_t me = getpid();
    snprintf(proot, sizeof(proot), "%s/mock_proc", td);
    snprintf(pself, sizeof(pself), "%s/%d", proot, (int)me);
    snprintf(cmd_p, sizeof(cmd_p), "%s/cmdline", pself);
    CHECK(mkdir(proot, 0700) == 0 && mkdir(pself, 0700) == 0, "mkdir mock_proc");

    const char mfp_cmd[] = "/vendor/bin/hw/mfp-daemon\0--flag";
    CHECK(write_all_file(cmd_p, mfp_cmd, sizeof(mfp_cmd), 0644) == 0, "write mock mfp cmdline");

    snprintf(pf, sizeof(pf), "%s/mfp_daemon.pid", td);
    CHECK(write_all_file(pf, "", 0u, 0644) == 0, "write empty pidfile");
    CHECK(dijun_fp_read_verified_pidfile(pf, NULL, NULL, NULL, true) == -1, "empty pidfile rejected");
    CHECK(dijun_fp_write_pidfile_atomic(pf, -5, (uid_t)-1, (gid_t)-1, 0644, NULL) == -EINVAL, "reject write neg pid");
    CHECK(dijun_fp_write_pidfile_atomic(pf, 1, (uid_t)-1, (gid_t)-1, 0644, NULL) == -EINVAL, "reject write pid 1");
    CHECK(dijun_fp_write_pidfile_atomic(pf, me, (uid_t)-1, (gid_t)-1, 0644, NULL) == 0, "atomic write pid ok");
    CHECK(dijun_fp_read_verified_pidfile(pf, "/vendor/bin/hw/mfp-daemon", "mfp-daemon", proot, false) == me,
          "verified read matches live pid + exact cmdline");

    /* Long /proc/<pid>/cmdline (>= 512B argv[1..N]) must still verify argv[0] without -EFBIG */
    char long_cmd[640];
    const char *a0 = "/vendor/bin/hw/mfp-daemon";
    size_t a0z = strlen(a0) + 1u;
    memcpy(long_cmd, a0, a0z);
    memset(long_cmd + a0z, 'X', sizeof(long_cmd) - a0z - 1u);
    long_cmd[sizeof(long_cmd) - 1u] = '\0';
    CHECK(write_all_file(cmd_p, long_cmd, sizeof(long_cmd), 0644) == 0, "write 640B cmdline");
    CHECK(dijun_fp_verify_pid_identity(me, "/vendor/bin/hw/mfp-daemon", "mfp-daemon", proot, false) == 0,
          "long cmdline (>511B argv tail) matches argv[0]");

    /* Truncated argv[0] without NUL inside 511B must be rejected */
    memset(long_cmd, 'Z', sizeof(long_cmd));
    CHECK(write_all_file(cmd_p, long_cmd, sizeof(long_cmd), 0644) == 0, "write unterminated 640B argv0");
    CHECK(dijun_fp_verify_pid_identity(me, NULL, "mfp-daemon", proot, false) == -ESRCH,
          "unterminated >=511B argv[0] rejected");

    /* Atomic write preserves exact mode 0644 under umask(0077) even when uid=gid=(uid_t)-1 */
    mode_t prev_um = umask(0077);
    char pf_um[512];
    snprintf(pf_um, sizeof(pf_um), "%s/umask_check.pid", td);
    CHECK(dijun_fp_write_pidfile_atomic(pf_um, me, (uid_t)-1, (gid_t)-1, 0644, NULL) == 0,
          "atomic write under umask 0077 ok");
    struct stat um_st;
    CHECK(stat(pf_um, &um_st) == 0 && (um_st.st_mode & 0777) == 0644,
          "atomic write enforces exact mode 0644 even with uid=gid=-1");
    umask(prev_um);

    /* Non-blocking FIFO rejection on pidfile & cgroup.procs */
    char pf_fifo[512];
    snprintf(pf_fifo, sizeof(pf_fifo), "%s/pid.fifo", td);
    CHECK(mkfifo(pf_fifo, 0600) == 0, "mkfifo pidfile");
    CHECK(dijun_fp_read_verified_pidfile(pf_fifo, NULL, NULL, NULL, true) == -1,
          "FIFO pidfile rejected without blocking");
    CHECK(dijun_fp_write_pidfile_atomic(pf_fifo, me, (uid_t)-1, (gid_t)-1, 0644, NULL) == -EINVAL,
          "FIFO target rejected on atomic write");

    const char alien_cmd[] = "/system/bin/unrelated_service";
    CHECK(write_all_file(cmd_p, alien_cmd, sizeof(alien_cmd), 0644) == 0, "overwrite mock cmdline");
    CHECK(dijun_fp_read_verified_pidfile(pf, "/vendor/bin/hw/mfp-daemon", "mfp-daemon", proot, false) == -1,
          "PID reuse detected and rejected");

    snprintf(decoy, sizeof(decoy), "%s/pid_decoy", td);
    snprintf(sym, sizeof(sym), "%s/pid_sym", td);
    CHECK(write_all_file(decoy, "SAFE\n", 5u, 0644) == 0, "write pid decoy");
    CHECK(symlink(decoy, sym) == 0, "symlink pid");
    CHECK(dijun_fp_write_pidfile_atomic(sym, me, (uid_t)-1, (gid_t)-1, 0644, NULL) == -ELOOP,
          "atomic write refuses symlink target");
    CHECK(dijun_fp_read_verified_pidfile(sym, NULL, NULL, NULL, true) == -1,
          "read refuses symlink pidfile");
    char *dc = read_whole_file(decoy, NULL);
    CHECK(dc != NULL && strcmp(dc, "SAFE\n") == 0, "pid decoy untouched");
    free(dc);

    snprintf(dirp, sizeof(dirp), "%s/pid_dir", td);
    CHECK(mkdir(dirp, 0700) == 0, "mkdir pid_dir");
    CHECK(dijun_fp_write_pidfile_atomic(dirp, me, (uid_t)-1, (gid_t)-1, 0644, NULL) == -EINVAL, "write dir rejected");
    CHECK(dijun_fp_read_verified_pidfile(dirp, NULL, NULL, NULL, true) == -1, "read dir rejected");

    const char nul_pid[] = "1234\0evil\n";
    CHECK(write_all_file(pf, nul_pid, sizeof(nul_pid) - 1u, 0644) == 0, "write embedded-NUL pidfile");
    CHECK(dijun_fp_read_verified_pidfile(pf, NULL, NULL, NULL, true) == -1, "embedded-NUL pidfile rejected");

    char exact64[64];
    memset(exact64, ' ', sizeof(exact64));
    memcpy(exact64, "1234", 4u);
    exact64[63] = 'X';
    CHECK(write_all_file(pf, exact64, sizeof(exact64), 0644) == 0, "write exact-64B dirty pidfile");
    CHECK(dijun_fp_read_verified_pidfile(pf, NULL, NULL, NULL, true) == -1, "exact-64B trailing char rejected");

    char big[128];
    memset(big, ' ', sizeof(big));
    memcpy(big, "1234", 4u);
    CHECK(write_all_file(pf, big, sizeof(big), 0644) == 0, "write oversized pidfile");
    CHECK(dijun_fp_read_verified_pidfile(pf, NULL, NULL, NULL, true) == -1, "oversized pidfile rejected");

    pid_t dead = fork();
    CHECK(dead >= 0, "fork dead child");
    if (dead == 0) _exit(0);
    int st = 0;
    CHECK(waitpid(dead, &st, 0) == dead, "reap dead child");
    CHECK(dijun_fp_write_pidfile_atomic(pf, dead, (uid_t)-1, (gid_t)-1, 0644, NULL) == 0, "write dead pid");
    CHECK(dijun_fp_read_verified_pidfile(pf, NULL, NULL, NULL, false) == -1, "dead pid rejected via ESRCH");

    char cgp[512], cgsym[512];
    snprintf(cgp, sizeof(cgp), "%s/cgroup.procs", td);
    const char *cg_txt = "100\n0\n1\n-5\n200\n200\nbadline\n300\n99999999\n";
    CHECK(write_all_file(cgp, cg_txt, strlen(cg_txt), 0644) == 0, "write mock cgroup.procs");
    pid_t plist[8];
    size_t pcnt = 0u;
    CHECK(dijun_fp_read_cgroup_procs_list(cgp, plist, 8u, &pcnt) == 0 && pcnt == 3u &&
          plist[0] == 100 && plist[1] == 200 && plist[2] == 300,
          "cgroup.procs deduped and sanitized");
    snprintf(cgsym, sizeof(cgsym), "%s/cgroup.sym", td);
    CHECK(symlink(cgp, cgsym) == 0, "symlink cgroup.procs");
    CHECK(dijun_fp_read_cgroup_procs_list(cgsym, plist, 8u, &pcnt) == -ELOOP, "symlink cgroup.procs rejected");
    CHECK(dijun_fp_read_cgroup_procs_list(pf_fifo, plist, 8u, &pcnt) == -EINVAL, "FIFO cgroup.procs rejected without blocking");
    const char cg_nul[] = "100\n\000200\n";
    CHECK(write_all_file(cgp, cg_nul, sizeof(cg_nul) - 1u, 0644) == 0, "write NUL cgroup.procs");
    CHECK(dijun_fp_read_cgroup_procs_list(cgp, plist, 8u, &pcnt) == -EINVAL, "embedded NUL cgroup.procs rejected");
    return 0;
}

struct stress_ctx {
    const char *conf_path;
    const char *sock_path;
    const char *pid_dir;
    const char *proot;
    atomic_int errors;
};

static void *stress_thread(void *raw)
{
    struct stress_ctx *sc = (struct stress_ctx *)raw;
    pid_t me = getpid();
    for (int i = 0; i < 60; ++i) {
        struct dijun_fod_mode_conf mc;
        if (dijun_fod_parse_mode_conf(sc->conf_path, &mc) != 0 ||
            mc.fingerdown_delay_ms != 20 || mc.haptic_on_enroll_touch != 0) {
            atomic_fetch_add(&sc->errors, 1);
        }
        int32_t ox = 0, oy = 0;
        dijun_fod_normalize_to_phys_sensor(720, 2502, 2346, 92, 3200, 607 + (i % 10), 2389, &ox, &oy);
        if (oy != 2389) {
            atomic_fetch_add(&sc->errors, 1);
        }
        struct dijun_fod_debounce_state db;
        memset(&db, 0, sizeof(db));
        if (dijun_fod_debounce_step(&db, true, 720, 2502, 100ULL, 20, &ox, &oy) ||
            !dijun_fod_debounce_step(&db, true, 720, 2502, 120ULL, 20, &ox, &oy)) {
            atomic_fetch_add(&sc->errors, 1);
        }
        char ppath[576];
        snprintf(ppath, sizeof(ppath), "%s/shared.pid", sc->pid_dir);
        if (dijun_fp_write_pidfile_atomic(ppath, me, (uid_t)-1, (gid_t)-1, 0644, NULL) != 0) {
            atomic_fetch_add(&sc->errors, 1);
        }
        pid_t rp = dijun_fp_read_verified_pidfile(ppath, "/vendor/bin/hw/mfp-daemon", "mfp-daemon", sc->proot, false);
        if (rp != me) {
            atomic_fetch_add(&sc->errors, 1);
        }
        int fd = connect_seqpacket(sc->sock_path);
        if (fd >= 0) {
            if (dijun_fp_sock_send(fd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                                   DIJUN_FP_OP_GET_HW_STATUS, (uint32_t)i, NULL, 0u) == 0) {
                struct dijun_sc_hdr rh;
                struct dijun_fp_hw_status_resp hws;
                if (dijun_fp_sock_recv(fd, &rh, (uint8_t *)&hws, (uint32_t)sizeof(hws), 500) != 0 ||
                    rh.status != 0) {
                    atomic_fetch_add(&sc->errors, 1);
                }
            }
            close(fd);
        } else {
            atomic_fetch_add(&sc->errors, 1);
        }
    }
    return NULL;
}

static int test_t11_concurrency_stress(const char *td, const char *src_root)
{
    char sdir[512], pdir[512], proot[512], pself[576], cmd_p[640], conf_p[640], spath[576];
    snprintf(sdir, sizeof(sdir), "%s/t11_state", td);
    snprintf(pdir, sizeof(pdir), "%s/t11_pids", td);
    snprintf(proot, sizeof(proot), "%s/t11_proc", td);
    snprintf(pself, sizeof(pself), "%s/%d", proot, (int)getpid());
    snprintf(cmd_p, sizeof(cmd_p), "%s/cmdline", pself);
    snprintf(conf_p, sizeof(conf_p), "%s/fingerprint-vdi/fp_mode.conf.default", src_root);
    snprintf(spath, sizeof(spath), "%s/fp_t11.v1", td);
    CHECK(mkdir(sdir, 0700) == 0 && mkdir(pdir, 0700) == 0 &&
          mkdir(proot, 0700) == 0 && mkdir(pself, 0700) == 0, "mkdir t11");
    const char cmd[] = "/vendor/bin/hw/mfp-daemon";
    CHECK(write_all_file(cmd_p, cmd, sizeof(cmd), 0644) == 0, "write t11 cmdline");

    struct dijun_fp_bridge_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.sock_dir = td;
    cfg.sock_name = "fp_t11.v1";
    cfg.state_dir = sdir;
    cfg.allow_self_uid = true;
    struct dijun_fp_bridge *br = dijun_fp_bridge_create(&cfg);
    CHECK(br != NULL && dijun_fp_bridge_start(br) == 0, "start t11 bridge");

    struct stress_ctx sc = {
        .conf_path = conf_p,
        .sock_path = spath,
        .pid_dir = pdir,
        .proot = proot,
        .errors = 0,
    };
    pthread_t ths[4];
    for (int i = 0; i < 4; ++i) {
        CHECK(pthread_create(&ths[i], NULL, stress_thread, &sc) == 0, "spawn stress thread");
    }
    for (int i = 0; i < 4; ++i) {
        CHECK(pthread_join(ths[i], NULL) == 0, "join stress thread");
    }
    dijun_fp_bridge_stop(br);
    dijun_fp_bridge_destroy(br);
    CHECK(atomic_load(&sc.errors) == 0, "zero concurrency stress errors");
    return 0;
}

int main(int argc, char **argv)
{
    const char *src_root = (argc >= 2 && argv[1][0]) ? argv[1] : ".";
    const char *fod_bin  = (argc >= 3 && argv[2][0]) ? argv[2] : NULL;
    const int fd_start = count_open_fds();

    const char *base_tmp = getenv("DIJUN_TEST_TMPDIR");
    if (!base_tmp || !base_tmp[0]) {
        base_tmp = ".build_tmp/mod08_wsa";
    }
    (void)mkdir(base_tmp, 0700);
    char tmpl[512];
    int tn = snprintf(tmpl, sizeof(tmpl), "%s/m08_XXXXXX", base_tmp);
    CHECK(tn > 0 && (size_t)tn < sizeof(tmpl), "tmp template len");
    char *td = mkdtemp(tmpl);
    CHECK(td != NULL, "mkdtemp");

    int rc = 0;
    if (rc == 0) rc = test_t1_peercred_and_tiers(td);
    if (rc == 0) rc = test_t2_geometry_and_normalize();
    if (rc == 0) rc = test_t3_mode_conf_contract(td, src_root);
    if (rc == 0) rc = test_t4_persistent_haptic_lifecycle();
    if (rc == 0) rc = test_t5_haptic_dedup_matrix();
    if (rc == 0) rc = test_t6_debounce_and_e2e(td, fod_bin);
    if (rc == 0) rc = test_t7_bridge_tip10005_and_failclosed(td);
    if (rc == 0) rc = test_t8_static_source_guards(src_root);
    if (rc == 0) rc = test_t9_diag_perm_and_symlink(td);
    if (rc == 0) rc = test_t10_pidfile_security_and_reuse(td);
    if (rc == 0) rc = test_t11_concurrency_stress(td, src_root);

    clean_dir_recursive(td);
    const int fd_end = count_open_fds();
    const int fd_delta = (fd_start >= 0 && fd_end >= 0) ? (fd_end - fd_start) : 0;
    if (rc == 0 && fd_delta != 0) {
        fprintf(stderr, "[MOD08_WSA_FAIL] fd leak detected: start=%d end=%d delta=%d\n",
                fd_start, fd_end, fd_delta);
        return 1;
    }
    if (rc == 0) {
        printf("MOD08_WSA_FOD_EDGE_HAPTICS_PASS checks=%d fd_delta=%d\n", g_checks_passed, fd_delta);
    }
    return rc;
}
